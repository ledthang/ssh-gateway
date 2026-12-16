'use strict';
function err(message, status = 400) {
  const e = Error(message);
  e.status = status;
  throw e;
}
function str(s, max = 256) {
  if (typeof s !== 'string' || !s.trim() || s.length > max) err('Invalid string');
  return s.trim();
}
function num(n, min = 1, max = 2147483647) {
  if (!Number.isSafeInteger(n) || n < min || n > max) err('Invalid integer');
  return n;
}
module.exports = { err, str, num };
