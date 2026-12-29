'use strict';
const test = require('node:test'),
  assert = require('node:assert/strict');
const { openEditor, saveEditor } = require('../src/ssh/editor');

function fixture() {
  const target = '/example.txt',
    session = {};
  const items = new Map([
    [target, { bytes: Buffer.from('before\n'), mode: 0o100640, uid: 1000, gid: 1001, mtime: 123 }]
  ]);
  const state = { renames: 0, publishing: 0, denyWrite: false };
  const lookup = path => {
    const item = items.get(path);
    if (!item) throw Error('not found');
    return item;
  };
  const attrs = item => ({
    isFile: () => true,
    mode: item.mode,
    uid: item.uid,
    gid: item.gid,
    mtime: item.mtime,
    size: item.bytes.length
  });
  const sftp = {
    _extensions: { 'posix-rename@openssh.com': '1' },
    realpath(path) {
      lookup(path);
      return path;
    },
    lstat: path => attrs(lookup(path)),
    stat: path => attrs(lookup(path)),
    fstat: attrs,
    open(path, flags, options) {
      if (flags === 'wx') {
        assert.equal(options.mode, 0o600);
        assert.ok(!items.has(path));
        items.set(path, { bytes: Buffer.alloc(0), mode: 0o100600, uid: 1000, gid: 1000, mtime: 124 });
      }
      if (path === target && flags === 'r+' && state.denyWrite) throw Error('permission denied');
      return lookup(path);
    },
    read(item, buffer, offset, length, pos) {
      return item.bytes.copy(buffer, offset, pos, Math.min(item.bytes.length, pos + length));
    },
    write(item, buffer, offset, length, pos) {
      assert.equal(pos, item.bytes.length);
      item.bytes = Buffer.concat([item.bytes, buffer.subarray(offset, offset + length)]);
    },
    fchown(item, uid, gid) {
      if (!state.refuseOwner) {
        item.uid = uid;
        item.gid = gid;
      }
    },
    fchmod(item, mode) {
      item.mode = 0o100000 | mode;
      if (state.compete) lookup(target).bytes = Buffer.from('other writer');
    },
    close() {},
    unlink(path) {
      items.delete(path);
    },
    ext_openssh_rename(stage, path) {
      state.renames++;
      items.set(path, lookup(stage));
      items.delete(stage);
      if (state.lost) throw Error('lost');
    }
  };
  const ctx = { session, remotePath: target, sftp, call: async (s, method, ...args) => s[method](...args), guard() {} };
  const open = () => openEditor(ctx);
  const save = (token, text) => saveEditor(ctx, { token, text }, () => state.publishing++);
  return { open, save, state, items, target, sftp };
}
test('OpenSSH optimistic editor publishes and preserves ordinary metadata', async () => {
  const { open, save, state, items, target } = fixture();
  const draft = await open();
  assert.equal(draft.optimistic, true);
  assert.ok(draft.token);
  assert.deepEqual(await save(draft.token, 'after\n'), { ok: true });
  const item = items.get(target);
  assert.equal(item.bytes.toString(), 'after\n');
  assert.deepEqual([item.uid, item.gid, item.mode], [1000, 1001, 0o100640]);
  assert.equal((await open()).text, 'after\n');
  assert.equal(items.size, 1);
  assert.equal(state.renames, 1);
  assert.equal(state.publishing, 1);
});
test('OpenSSH refuses unavailable rename, special permissions and nonwritable targets', async () => {
  for (const mode of ['extension', 'special', 'write']) {
    const { open, state, items, target, sftp } = fixture();
    if (mode === 'extension') delete sftp._extensions['posix-rename@openssh.com'];
    if (mode === 'special') items.get(target).mode |= 0o4000;
    if (mode === 'write') state.denyWrite = true;
    assert.equal((await open()).token, undefined);
    assert.equal(state.renames, 0);
  }
});
test('OpenSSH detects a competing change after staging without publication', async () => {
  const { open, save, state, items, target } = fixture();
  const { token } = await open();
  state.compete = true;
  await assert.rejects(save(token, 'draft'), { status: 409 });
  assert.equal(items.get(target).bytes.toString(), 'other writer');
  assert.equal(items.size, 1);
  assert.equal(state.renames, 0);
  assert.equal(state.publishing, 0);
});
test('OpenSSH refuses publication when original ownership cannot be reproduced', async () => {
  const { open, save, state, items, target } = fixture();
  const { token } = await open();
  state.refuseOwner = true;
  await assert.rejects(save(token, 'draft'), { status: 501 });
  assert.equal(items.get(target).bytes.toString(), 'before\n');
  assert.equal(items.size, 1);
  assert.equal(state.renames, 0);
});
test('OpenSSH lost publication receipt cannot be retried', async () => {
  const { open, save, state, items, target } = fixture();
  const { token } = await open();
  state.lost = true;
  await assert.rejects(save(token, 'draft'), /outcome unknown/);
  await assert.rejects(save(token, 'draft'), { status: 409 });
  assert.equal(items.get(target).bytes.toString(), 'draft');
  assert.equal(state.renames, 1);
  assert.equal(items.size, 1);
});
