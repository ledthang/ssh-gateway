'use strict';
const { StringDecoder } = require('node:string_decoder');
const OUTPUT_LIMIT = 65536;
// Preserve the existing UTF-16 code-unit cap without storing half a surrogate.
function boundedAppend(old, text, limit = OUTPUT_LIMIT) {
  const remaining = limit - old.length;
  if (remaining <= 0) return old;
  let part = text.slice(0, remaining);
  if (part.length && /[\uD800-\uDBFF]$/.test(part)) part = part.slice(0, -1);
  return old + part;
}
function createOutput() {
  const decoder = new StringDecoder('utf8');
  let value = '',
    full = false;
  const append = text => {
    if (full) return;
    const remaining = OUTPUT_LIMIT - value.length;
    value = boundedAppend(value, text);
    if (text.length > remaining || value.length >= OUTPUT_LIMIT) full = true;
  };
  return {
    write(bytes) {
      if (!full) append(decoder.write(bytes));
      return value;
    },
    finish() {
      if (!full) append(decoder.end());
      return value;
    },
    value() {
      return value;
    }
  };
}
module.exports = { createOutput, boundedAppend, OUTPUT_LIMIT };
