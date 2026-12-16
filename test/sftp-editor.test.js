'use strict';
const test = require('node:test'),
  assert = require('node:assert/strict');
const { createHash } = require('node:crypto');
const createSftp = require('./sftp-fixture').withHumanAccess(require('../src/ssh/sftp').createSftp);
const hash = b => createHash('sha256').update(b).digest('hex');
function fixture(mode = 'saved') {
  const actor = { source: 'session', sessionHash: 'fixture', id: 1 },
    audit = [],
    grants = new Set(['sftp:read', 'sftp:write']);
  const target = { host_name: 'example-host', username: 'operator' };
  const state = {
    bytes: Buffer.from('\uFEFFbefore\r\n'),
    version: '1',
    path: '/example.txt',
    writes: 0,
    regular: true
  };
  const attr = () => ({ isFile: () => state.regular, size: state.bytes.length });
  const sftp = {
    realpath(p, cb) {
      cb(null, state.path);
    },
    lstat(p, cb) {
      cb(null, attr());
    },
    stat(p, cb) {
      cb(null, attr());
    },
    fstat(h, cb) {
      cb(null, attr());
    },
    open(path, flags, ...args) {
      if (flags === 'wx') {
        assert.equal(args[0].mode, 0o600);
        assert.match(path, /^\/.ssh-gateway-edit-.*\.part$/);
        state.stage = Buffer.alloc(0);
      } else assert.equal(flags, 'r');
      args.at(-1)(null, path);
    },
    read(h, b, o, l, p, cb) {
      cb(null, state.bytes.copy(b, o, p, Math.min(state.bytes.length, p + l)));
    },
    write(h, b, o, l, p, cb) {
      assert.equal(p, state.stage.length);
      state.stage = Buffer.concat([state.stage, b.subarray(o, o + l)]);
      cb();
    },
    close(h, cb) {
      cb();
    },
    unlink(path, cb) {
      delete state.stage;
      cb();
    },
    end() {}
  };
  const fileEditor =
    mode === 'unsupported'
      ? undefined
      : {
          inspect: async () => ({ version: state.version, sha256: hash(state.bytes) }),
          async replaceStaged({ version, path, sha256 }) {
            state.writes++;
            assert.equal(path, state.path);
            assert.equal(sha256, hash(state.stage));
            if (mode === 'race') {
              state.bytes = Buffer.from('another writer');
              state.version = '2';
            }
            if (version !== state.version) return 'conflict';
            state.bytes = state.stage;
            delete state.stage;
            state.version = '3';
            if (mode === 'lost') throw Error('missing receipt');
            return 'saved';
          }
        };
  const session = { identity: 1, actor, channel: {}, ws: { readyState: 1 }, conn: { sftp: cb => cb(null, sftp) } };
  const handler = createSftp({
    sessions: new Map([['fixture', session]]),
    authorized: () => true,
    required: id => id,
    getTarget: () => target,
    fileEditor,
    safeAudit: (...args) => audit.push(args),
    webAuth: { stillActive: () => true, scope: () => true, canIdentity: (_actor, _id, p) => grants.has(p) }
  });
  const run = (op, data = {}, user = actor) =>
    handler('/api/sftp/' + op, { path: 'example.txt', identity_id: 1, session_id: 'fixture', ...data }, user);
  return { run, state, grants, actor, audit, handler };
}
test('editor preserves BOM and CRLF, verifies staged content and re-reads without logging text', async () => {
  const { run, state, audit } = fixture();
  const { token, path, host, account } = await run('edit');
  assert.deepEqual([path, host, account], ['/example.txt', 'example-host', 'operator']);
  assert.deepEqual(await run('save', { token, text: 'after\n' }), { ok: true });
  assert.equal(state.bytes.toString(), '\uFEFFafter\r\n');
  assert.equal((await run('edit')).text, 'after\r\n');
  assert.deepEqual(
    audit.map(x => x.slice(1)),
    [
      ['sftp.edit', 1],
      ['sftp.save', 1],
      ['sftp.edit', 1]
    ]
  );
});
test('an unsupported server stays read-only, including forged save attempts', async () => {
  const { run, state } = fixture('unsupported');
  assert.equal((await run('edit')).token, undefined);
  await assert.rejects(run('save', { token: 'fake', text: 'overwrite' }), { status: 409 });
  assert.equal(state.writes, 0);
  assert.equal(state.stage, undefined);
});
test('conflict at publication preserves the competing change and removes staging', async () => {
  const { run, state } = fixture('race');
  const { token } = await run('edit');
  await assert.rejects(run('save', { token, text: 'draft' }), { status: 409 });
  assert.equal(state.bytes.toString(), 'another writer');
  assert.equal(state.stage, undefined);
});
test('lost receipt cannot be replayed', async () => {
  const { run, state } = fixture('lost');
  const { token } = await run('edit');
  await assert.rejects(run('save', { token, text: 'draft' }), /outcome unknown/);
  await assert.rejects(run('save', { token, text: 'draft' }), { status: 409 });
  assert.equal(state.writes, 1);
});
test('edit rechecks both permissions, session, target, file type and UTF-8 byte limit', async () => {
  for (const field of ['sftp:read', 'sftp:write', 'path', 'bytes', 'regular', 'version', 'size', 'binary', 'revoked']) {
    const { run, state, grants, actor, handler } = fixture();
    await assert.rejects(run('edit', {}, { ...actor, source: 'key' }), { status: 403 });
    const { token } = await run('edit');
    await assert.rejects(run('save', { token, text: 'bad' }, { ...actor, sessionHash: 'other' }), { status: 403 });
    if (field.startsWith('sftp:')) grants.delete(field);
    else if (field === 'revoked') handler.revoke(slot => slot.permission === 'sftp:read');
    else if (field === 'regular') state.regular = false;
    else if (field === 'bytes') state.bytes = Buffer.from('changed');
    else if (field === 'path' || field === 'version') state[field] = '/changed';
    const text = field === 'size' ? '界'.repeat(23000) : field === 'binary' ? '\0' : 'draft';
    await assert.rejects(run('save', { token, text }), {
      status: field.startsWith('sftp:')
        ? 403
        : field === 'regular' || field === 'binary'
          ? 415
          : field === 'size'
            ? 413
            : 409
    });
    assert.equal(state.writes, 0);
  }
});
