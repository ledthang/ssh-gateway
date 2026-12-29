'use strict';
const { createHash } = require('node:crypto');
const { previewText, MAX_PREVIEW_BYTES } = require('./preview');
const digest = bytes => createHash('sha256').update(bytes).digest('hex');

// ssh2 1.17 checks this negotiated extension internally before sending rename.
// No SFTP v3 rename, unlink-then-rename or direct write fallback.
const supported = sftp =>
  typeof sftp.ext_openssh_rename === 'function' && sftp._extensions?.['posix-rename@openssh.com'] === '1';
const metadata = attrs => {
  if (
    !attrs?.isFile?.() ||
    !Number.isInteger(attrs.mode) ||
    (attrs.mode & 0o170000) !== 0o100000 ||
    attrs.mode & 0o7000 ||
    ![attrs.uid, attrs.gid, attrs.mtime].every(n => Number.isInteger(n) && n >= 0 && n <= 0xffffffff) ||
    !Number.isSafeInteger(attrs.size) ||
    attrs.size < 0 ||
    attrs.size > MAX_PREVIEW_BYTES
  )
    return null;
  return { mode: attrs.mode, uid: attrs.uid, gid: attrs.gid, size: attrs.size, mtime: attrs.mtime };
};
const same = (a, b) => a !== null && b !== null && JSON.stringify(a) === JSON.stringify(b);
const sameOwnerMode = (a, b) => a && b && a.uid === b.uid && a.gid === b.gid && a.mode === b.mode;

async function inspect({ sftp, call, guard, path }) {
  if (!supported(sftp)) return null;
  const before = metadata(await call(sftp, 'lstat', path));
  if (!before || (await call(sftp, 'realpath', path)) !== path) return null;
  // Opening without truncation verifies the remote account can write the
  // original file, not merely replace its directory entry.
  const handle = await call(sftp, 'open', path, 'r+');
  try {
    if (!same(before, metadata(await call(sftp, 'fstat', handle)))) return null;
    const { bytes } = await previewText({ sftp, call, guard, remotePath: path, includeBytes: true });
    if (
      bytes.length !== before.size ||
      !same(before, metadata(await call(sftp, 'fstat', handle))) ||
      !same(before, metadata(await call(sftp, 'lstat', path)))
    )
      return null;
    const sha256 = digest(bytes);
    return { version: JSON.stringify({ ...before, sha256 }), sha256 };
  } finally {
    await call(sftp, 'close', handle);
  }
}

async function replaceStaged({ sftp, call, guard, path, originalPath, version, stage, sha256, publishing }) {
  if (!supported(sftp)) return 'refused';
  const expected = JSON.parse(version);
  let handle;
  try {
    const before = metadata(await call(sftp, 'lstat', stage));
    if (!before) return 'refused';
    handle = await call(sftp, 'open', stage, 'r+');
    if (!same(before, metadata(await call(sftp, 'fstat', handle)))) return 'refused';
    if (before.uid !== expected.uid || before.gid !== expected.gid)
      await call(sftp, 'fchown', handle, expected.uid, expected.gid);
    await call(sftp, 'fchmod', handle, expected.mode & 0o777);
    if (!sameOwnerMode(metadata(await call(sftp, 'fstat', handle)), expected)) return 'refused';
    await call(sftp, 'close', handle);
    handle = null;
    const staged = metadata(await call(sftp, 'lstat', stage));
    if (!sameOwnerMode(staged, expected)) return 'refused';
    const { bytes } = await previewText({ sftp, call, guard, remotePath: stage, includeBytes: true });
    if (digest(bytes) !== sha256 || !same(staged, metadata(await call(sftp, 'lstat', stage)))) return 'refused';
  } catch {
    guard();
    return 'refused';
  } finally {
    if (handle) await call(sftp, 'close', handle).catch(() => {});
  }
  // These are optimistic checks, not inode identity or an atomic CAS.
  // A concurrent writer can still change the name or bytes before rename.
  try {
    if (!metadata(await call(sftp, 'lstat', originalPath)) || (await call(sftp, 'realpath', originalPath)) !== path)
      return 'conflict';
    const current = await inspect({ sftp, call, guard, path });
    if (current?.version !== version) return 'conflict';
    if (
      !sameOwnerMode(metadata(await call(sftp, 'lstat', originalPath)), expected) ||
      (await call(sftp, 'realpath', originalPath)) !== path
    )
      return 'conflict';
  } catch {
    guard();
    return 'conflict';
  }
  guard();
  publishing();
  await call(sftp, 'ext_openssh_rename', stage, path);
  return 'saved';
}
module.exports = { inspect, replaceStaged };
