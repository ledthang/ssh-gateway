'use strict';

const { randomUUID } = require('node:crypto');
const { err } = require('../core/validation');

const STAGE_PREFIX = '.ssh-gateway-upload-';
const { setHandleMode, validateMode } = require('./permissions');
const { checkSize } = require('./transfer');
const { requestWindow } = require('./request-window');
const CHUNK_BYTES = 32768;
const unknownPublication = (status = 502) =>
  Object.assign(Error('Upload outcome unknown. Refresh and inspect the destination before retrying.'), { status });

// SFTP v3 rename is not a portable atomic no-replace operation. Publish with
// an OpenSSH hard link instead, and never fall back to writing the final path.
async function uploadNewFile({
  sftp,
  call,
  guard,
  windowSize = 1,
  remotePath,
  mode,
  bytes,
  source = [bytes],
  limit = 8 * 1024 * 1024,
  expected = bytes?.length,
  beforePublish = () => {},
  onStart = () => {},
  onBytes = () => {}
}) {
  if (mode !== undefined) validateMode(mode);
  if (expected != null) checkSize(expected, limit);
  let size = 0;
  const split = remotePath.lastIndexOf('/') + 1;
  const name = remotePath.slice(split);
  if (!name || name === '.' || name === '..' || name.startsWith(STAGE_PREFIX))
    err('Choose a valid destination filename');
  // Retain the exact remote directory spelling. Local normalization could
  // change the meaning of ".." after a remote symlink.
  const stage = remotePath.slice(0, split) + STAGE_PREFIX + randomUUID() + '.part';
  if (stage.length > 2048) err('Upload directory path is too long');
  let created = false,
    handle = null,
    cleanupPending = false,
    modeUnconfirmed = false;
  try {
    try {
      handle = await call(sftp, 'open', stage, 'wx', { mode: 0o600 });
      created = true;
      onStart();
      const writes = requestWindow();
      let scheduled = 0;
      try {
        for await (const chunk of source) {
          guard();
          writes.check();
          checkSize(scheduled + chunk.length, limit);
          if (expected != null && scheduled + chunk.length > expected) err('Upload size mismatch');
          for (let offset = 0; offset < chunk.length; offset += CHUNK_BYTES) {
            const length = Math.min(CHUNK_BYTES, chunk.length - offset),
              position = scheduled;
            writes.push(async () => {
              await call(sftp, 'write', handle, chunk, offset, length, position);
              size += length;
              onBytes(length);
            });
            scheduled += length;
            if (writes.length >= windowSize) await writes.take();
          }
        }
      } finally {
        await writes.drain();
      }
      guard();
      if (expected != null && size !== expected) err('Upload size mismatch');
      // Never widen staging permissions on a failed or colliding publication.
      // Keep the original handle for chmod and flush nonempty custom uploads.
      if (mode === undefined) {
        await call(sftp, 'close', handle);
        handle = null;
      } else if (size) await call(sftp, 'ext_openssh_fsync', handle);
    } catch (error) {
      guard();
      if ([400, 413].includes(error.status)) throw error;
      err('Could not stage the upload', 502);
    }
    beforePublish();
    try {
      await call(sftp, 'ext_openssh_hardlink', stage, remotePath);
    } catch (error) {
      // Only an explicit SFTP rejection proves that the hardlink failed. A lost
      // reply (including a post-call authority failure) cannot prove nonpublication.
      try {
        guard();
      } catch (e) {
        throw unknownPublication(e.status);
      }
      if (error.code === 8 || error.message === 'Server does not support this extended request')
        err('This SFTP server does not support safe uploads', 501);
      if (![2, 3, 4, 5].includes(error.code)) throw unknownPublication();
      let exists = false;
      try {
        await call(sftp, 'lstat', remotePath);
        exists = true;
      } catch {
        guard();
      }
      if (exists) err('Destination already exists; choose another filename', 409);
      err('Could not publish the upload without overwriting', 502);
    }
    if (mode !== undefined) {
      try {
        await setHandleMode(sftp, call, handle, mode);
      } catch {
        modeUnconfirmed = true;
      }
    }
  } finally {
    if (handle)
      try {
        await call(sftp, 'close', handle);
      } catch {
        /* The operation closes the channel. */
      }
    if (created)
      try {
        await call(sftp, 'unlink', stage);
      } catch {
        cleanupPending = true;
      }
  }
  return { cleanupPending, ...(modeUnconfirmed ? { modeUnconfirmed } : {}), ...(bytes ? {} : { size }) };
}
module.exports = { uploadNewFile, unknownPublication };
