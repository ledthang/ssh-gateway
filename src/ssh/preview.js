'use strict';

const { TextDecoder } = require('node:util');
const { err } = require('../core/validation');

const MAX_PREVIEW_BYTES = 64 * 1024;
const tooLarge = () => err('File is too large to preview (64 KiB maximum)', 413);

function checkFile(attrs) {
  if (!attrs?.isFile?.()) err('Only regular files can be previewed', 415);
  if (!Number.isSafeInteger(attrs.size) || attrs.size < 0) err('Could not determine the file size', 502);
  if (attrs.size > MAX_PREVIEW_BYTES) tooLarge();
}

function decodePreview(bytes) {
  let text;
  try {
    text = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  } catch {
    err('Preview only supports UTF-8 text', 415);
  }
  for (const ch of text) {
    const n = ch.charCodeAt(0);
    if ((n < 32 && n !== 9 && n !== 10 && n !== 13) || (n >= 127 && n <= 159))
      err('Preview only supports plain text', 415);
  }
  return text;
}

async function previewText({ sftp, call, guard, remotePath, includeBytes = false }) {
  // Check both the path and the opened handle. A listing or a stat by path
  // is not evidence of what the server actually opened.
  checkFile(await call(sftp, 'stat', remotePath));
  const handle = await call(sftp, 'open', remotePath, 'r');
  const bytes = Buffer.alloc(MAX_PREVIEW_BYTES + 1);
  let size = 0;
  try {
    checkFile(await call(sftp, 'fstat', handle));
    while (true) {
      const length = Math.min(16384, bytes.length - size);
      let result;
      try {
        result = await call(sftp, 'read', handle, bytes, size, length, size);
      } catch (e) {
        guard();
        if (e.code === 1) break;
        throw e;
      }
      const count = Array.isArray(result) ? result[0] : result;
      if (!Number.isInteger(count) || count < 0 || count > length) err('Invalid SFTP read response', 502);
      if (count === 0) break;
      size += count;
      if (size > MAX_PREVIEW_BYTES) tooLarge();
    }
    const data = bytes.subarray(0, size);
    return { text: decodePreview(data), ...(includeBytes ? { bytes: data } : {}) };
  } finally {
    try {
      await call(sftp, 'close', handle);
    } catch {
      /* The SFTP operation closes its own channel. */
    }
  }
}
module.exports = { previewText, decodePreview, MAX_PREVIEW_BYTES };
