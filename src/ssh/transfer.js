'use strict';
const { err } = require('../core/validation');
const GiB = 2 ** 30;
function transferLimit(gib = 10) {
  if (!Number.isInteger(gib) || gib < 1 || gib > 1024) err('Transfer limit must be 1–1024 GiB');
  return gib * GiB;
}
function checkSize(size, limit) {
  if (!Number.isSafeInteger(size) || size < 0) err('Invalid transfer size');
  if (size > Math.min(limit, 1024 * GiB)) err('File size limit exceeded', 413);
}

const { requestWindow } = require('./request-window');
async function downloadFile({ sftp, remotePath, call, guard, limit, write, meter, windowSize = 1 }) {
  const attrs = await call(sftp, 'stat', remotePath);
  if (attrs.size != null) checkSize(attrs.size, limit);
  const handle = await call(sftp, 'open', remotePath, 'r');
  const reads = requestWindow(),
    block = windowSize === 1 ? 65536 : 32768;
  let size = 0,
    next = 0;
  async function read(position, length) {
    const buffer = Buffer.alloc(length);
    let result;
    try {
      result = await call(sftp, 'read', handle, buffer, 0, length, position);
    } catch (e) {
      guard();
      if (e.code === 1) return buffer.subarray(0, 0);
      throw e;
    }
    const count = Array.isArray(result) ? result[0] : result;
    if (!Number.isInteger(count) || count < 0 || count > length) err('Invalid SFTP read response', 502);
    return buffer.subarray(0, count);
  }
  try {
    meter.start(attrs.size);
    for (;;) {
      // Speculate only within the stat snapshot. Probe growth and unknown
      // sizes one request at a time, including one byte past the limit.
      while (reads.length < windowSize && (!reads.length || next < attrs.size)) {
        const position = next,
          length = Math.min(block, limit + 1 - position);
        reads.push(async () => ({ end: position + length, data: await read(position, length) }));
        next += length;
      }
      const part = await reads.take();
      let data = part.data;
      for (;;) {
        guard();
        if (!data.length) return size;
        size += data.length;
        checkSize(size, limit);
        await write(data);
        guard();
        meter.bytes(data.length);
        if (size === part.end) break;
        reads.check();
        data = await read(size, part.end - size);
      }
    }
  } finally {
    try {
      await reads.drain();
    } finally {
      await call(sftp, 'close', handle);
    }
  }
}
// JSON downloads retain one fixed-size accumulator, never a list of read buffers.
async function downloadBufferedFile({ signal, ...options }) {
  signal.throwIfAborted();
  let buffer = Buffer.alloc(options.limit),
    offset = 0;
  const release = () => {
    buffer = null;
  };
  signal.addEventListener('abort', release, { once: true });
  try {
    const bytes = await downloadFile({
      ...options,
      write: chunk => {
        signal.throwIfAborted();
        chunk.copy(buffer, offset);
        offset += chunk.length;
      }
    });
    signal.throwIfAborted();
    return { data: buffer.toString('base64', 0, bytes), bytes };
  } finally {
    release();
    signal.removeEventListener('abort', release);
  }
}
module.exports = { transferLimit, checkSize, downloadFile, downloadBufferedFile };
