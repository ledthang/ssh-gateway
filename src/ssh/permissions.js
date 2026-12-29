'use strict';
const { err } = require('../core/validation');

function validateMode(mode) {
  if (!Number.isInteger(mode) || mode < 0 || mode > 0o777) err('Expected permissions from 0000 to 0777');
  return mode;
}

async function setHandleMode(sftp, call, handle, mode) {
  await call(sftp, 'fchmod', handle, mode);
  const attrs = await call(sftp, 'fstat', handle);
  if (!Number.isInteger(attrs?.mode) || (attrs.mode & 0o7777) !== mode) err('Could not verify permissions', 502);
}

// Use the same handle for verification and chmod. Never retry with a
// path-based chmod when a server rejects opening a directory or file.
async function changeMode({ sftp, call, guard, remotePath, expected, mode }) {
  validateMode(mode);
  if (
    !Number.isInteger(expected) ||
    expected < 0 ||
    expected > 0xffff ||
    ![0o100000, 0o040000].includes(expected & 0o170000) ||
    expected & 0o7000
  )
    err('Unsupported file type or special permissions', 415);
  const check = attrs => {
    if (attrs?.mode !== expected) err('Permissions changed. Refresh Files and try again.', 409);
  };
  let handle,
    attempted = false;
  try {
    check(await call(sftp, 'lstat', remotePath));
    handle = await call(sftp, 'open', remotePath, 'r');
    check(await call(sftp, 'fstat', handle));
    check(await call(sftp, 'lstat', remotePath));
    attempted = true;
    await setHandleMode(sftp, call, handle, mode);
  } catch (error) {
    guard();
    if (error.status === 409) throw error;
    err(
      attempted
        ? 'Could not confirm permissions. Refresh Files to verify.'
        : 'Cannot open this item to change permissions.',
      502
    );
  } finally {
    if (handle) await call(sftp, 'close', handle).catch(() => {});
  }
}
module.exports = { validateMode, setHandleMode, changeMode };
