'use strict';
const test = require('node:test'),
  assert = require('node:assert/strict');
const { inspect, privateIPv4 } = require('../scripts/check-public-data');

test('public data scan flags private IPv4 ranges but permits reserved documentation addresses', () => {
  const address = (...parts) => parts.join('.');
  const privateRanges = [
    [10, 1, 2, 3],
    [172, 16, 0, 1],
    [172, 31, 0, 1],
    [192, 168, 0, 1],
    [169, 254, 0, 1],
    [100, 64, 0, 1]
  ];
  for (const parts of privateRanges) assert.equal(privateIPv4(address(...parts)), true);
  const reserved = [
    [127, 0, 0, 1],
    [192, 0, 2, 10],
    [198, 51, 100, 20],
    [203, 0, 113, 30]
  ];
  for (const parts of reserved) assert.equal(privateIPv4(address(...parts)), false);
});

test('public data scan checks added hunk lines and never returns the matched private value', () => {
  const host = ['fixture', 'internal'].join('.');
  const ip = [10, 1, 2, 3].join('.');
  const lines = ['diff --git a/example b/example', '+++ b/example', '@@ -1 +1,2 @@', '-' + ip, '+' + host, '+' + ip];
  const diff = lines.join('\n');
  assert.deepEqual(inspect(diff), [
    { line: 5, category: 'private DNS suffix' },
    { line: 6, category: 'private IPv4' }
  ]);
});
