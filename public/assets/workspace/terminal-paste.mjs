const MAX_PASTE_BYTES = 64 * 1024;
// Enough room for worst-case JSON escaping under the gateway's 32 KiB frame cap.
const INPUT_CHUNK_BYTES = 4096;

function inspectPaste(text) {
  if (typeof text !== 'string' || !text) return { empty: true };
  if (text.length > MAX_PASTE_BYTES) return { error: 'Paste limit: 64 KiB of text.' };
  const bytes = new TextEncoder().encode(text).byteLength;
  if (bytes > MAX_PASTE_BYTES) return { error: 'Paste limit: 64 KiB of text.' };
  for (const char of text) {
    const point = char.codePointAt(0);
    if ((point < 32 && point !== 9 && point !== 10 && point !== 13) || (point >= 127 && point <= 159))
      return { error: 'Paste only supports plain text without terminal control characters.' };
  }
  const lines = text.split(/\r\n|[\r\n\u2028\u2029]/).length;
  return { bytes, lines, confirm: lines > 1 || bytes > INPUT_CHUNK_BYTES };
}

function* inputChunks(text) {
  let offset = 0,
    start = 0,
    bytes = 0;
  for (const char of text) {
    const point = char.codePointAt(0),
      count = point < 128 ? 1 : point < 2048 ? 2 : point < 65536 ? 3 : 4;
    if (bytes + count > INPUT_CHUNK_BYTES) {
      yield text.slice(start, offset);
      start = offset;
      bytes = 0;
    }
    bytes += count;
    offset += char.length;
  }
  if (offset > start) yield text.slice(start);
}

export { inspectPaste, inputChunks, MAX_PASTE_BYTES, INPUT_CHUNK_BYTES };
