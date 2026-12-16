'use strict';
const test = require('node:test'),
  assert = require('node:assert/strict');
const { changeMode, validateMode } = require('../src/ssh/permissions');
const { uploadNewFile } = require('../src/ssh/upload');
const createSftp = require('./sftp-fixture').withHumanAccess(require('../src/ssh/sftp').createSftp);

test('permission display and octal inputs preserve zero and show special bits', async () => {
  const { permissionText, parsePermissions } = await import('../public/assets/workspace/file-model.mjs');
  assert.equal(permissionText(0o100640), 'rw-r-----');
  assert.equal(permissionText(0o41777), 'rwxrwxrwt');
  assert.equal(permissionText(0o106400), 'r-S--S---');
  assert.equal(permissionText(0o100000), '---------');
  assert.equal(permissionText(0), '—');
  assert.equal(parsePermissions('0000'), 0);
  assert.equal(parsePermissions('755'), 0o755);
  assert.equal(parsePermissions('0644'), 0o644);
  for (const value of ['4755', '888', '-1', '07', ' 644']) assert.equal(parsePermissions(value), null);
  for (const value of [null, undefined, -1, 512, 0o4755, 1.5, '644'])
    assert.throws(() => validateMode(value), { status: 400 });
});

test('chmod uses only the checked handle and rejects stale, special and linked entries', async () => {
  for (const expected of [0o100600, 0o40755]) {
    const calls = [];
    let mode = expected;
    const call = async (_, op, h, m) => {
      calls.push(op);
      if (op === 'open') return 'handle';
      if (op === 'fchmod') {
        assert.equal(h, 'handle');
        mode = (mode & 0o170000) | m;
      }
      return { mode };
    };
    const ctx = { expected, mode: 0o700, remotePath: 'item', call, guard() {} };
    await changeMode(ctx);
    assert.deepEqual(calls, ['lstat', 'open', 'fstat', 'lstat', 'fchmod', 'fstat', 'close']);
    for (const v of [0o120777, 0o104755, 0o41777, 0o10644])
      await assert.rejects(changeMode({ ...ctx, expected: v }), { status: 415 });
    await assert.rejects(changeMode(ctx), { status: 409 });
    mode = 0o120777;
    await assert.rejects(changeMode(ctx), { status: 409 });
    assert.equal(calls.filter(x => x === 'fchmod').length, 1);
  }
});

test('upload permissions apply only after successful publication, with no path fallback', async () => {
  for (const failure of ['collision', 'chmod', 'none']) {
    const events = [];
    const call = async (_, op, h, arg) => {
      events.push(op);
      if (op === 'open') return 'handle';
      if (op === 'ext_openssh_hardlink' && failure === 'collision') throw Object.assign(Error(), { code: 4 });
      if (op === 'fchmod') {
        assert.equal(h, 'handle');
        assert.equal(arg, 0o640);
        if (failure === 'chmod') throw Error();
      }
      if (op === 'fstat') return { mode: 0o100640 };
    };
    const request = uploadNewFile({ remotePath: 'new.txt', mode: 0o640, bytes: Buffer.from('test'), call, guard() {} });
    if (failure === 'collision') {
      await assert.rejects(request, { status: 409 });
      assert.ok(!events.includes('fchmod'));
    } else {
      assert.equal(!!(await request).modeUnconfirmed, failure === 'chmod');
      assert.ok(events.indexOf('fchmod') > events.indexOf('ext_openssh_hardlink'));
      assert.ok(events.indexOf('ext_openssh_fsync') < events.indexOf('ext_openssh_hardlink'));
    }
    assert.ok(!events.includes('chmod'));
    assert.equal(events.at(-1), 'unlink');
  }
});

test('chmod requires read and write grants and an exact terminal, mkdir passes the requested mode', async () => {
  const actor = { source: 'session', sessionHash: 'fixture', id: 1 };
  let opened = 0,
    missing = 'sftp:read';
  const session = {
    actor,
    identity: 1,
    ws: { readyState: 1 },
    channel: {},
    conn: {
      sftp(cb) {
        opened++;
        cb(null, {
          mkdir(p, a, done) {
            assert.equal(a.mode, 0o750);
            done();
          },
          end() {}
        });
      }
    }
  };
  const handler = createSftp({
    sessions: new Map([['fixture', session]]),
    authorized: () => true,
    getTarget: () => ({}),
    required: id => id,
    safeAudit() {},
    webAuth: { stillActive: () => true, scope: () => true, canIdentity: (_a, _i, p) => p !== missing }
  });
  const body = { session_id: 'fixture', identity_id: 1, path: 'item', mode: 0o750, expected_mode: 0o40755 };
  for (missing of ['sftp:read', 'sftp:write'])
    await assert.rejects(handler('/api/sftp/chmod', body, actor), { status: 403 });
  missing = null;
  await assert.rejects(handler('/api/sftp/chmod', body, { ...actor, sessionHash: 'different' }), { status: 403 });
  await assert.rejects(handler('/api/sftp/chmod', body, { ...actor, source: 'key' }), { status: 403 });
  await assert.rejects(handler('/api/sftp/mkdir', { ...body, mode: 0o1777 }, actor), { status: 400 });
  assert.equal(opened, 0);
  await handler('/api/sftp/mkdir', body, actor);
  assert.equal(opened, 1);
});
