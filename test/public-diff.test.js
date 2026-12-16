'use strict';
const test = require('node:test'),
  assert = require('node:assert/strict');
const { findings, scanDiff } = require('../scripts/check-public-diff');

test('public diff gate distinguishes private literals from documentation networks', () => {
  for (const address of [
    [10, 1, 2, 3],
    [172, 16, 0, 1],
    [172, 31, 255, 255],
    [192, 168, 1, 2]
  ])
    assert.deepEqual(findings(address.join('.')), ['private IPv4']);
  for (const address of ['192.0.2.10', '198.51.100.2', '203.0.113.5', '127.0.0.1', '172.32.0.1'])
    assert.deepEqual(findings(address), []);
  assert.deepEqual(findings(['fixture', 'internal'].join('.')), ['local DNS name']);
  assert.deepEqual(findings('example.com'), []);
  assert.deepEqual(findings([10, 1, 2, 3].join('.') + ' // public-fixture: synthetic'), []);
});

test('only additions are inspected and reports omit suspect values', () => {
  const value = [10, 1, 2, 3].join('.');
  const diff = [
    'diff --git a/example.js b/example.js',
    '--- a/example.js',
    '+++ b/example.js',
    '@@ -1,2 +1,2 @@',
    '-' + value,
    '+example.com',
    '+' + value
  ].join('\n');
  assert.deepEqual(scanDiff(diff), [{ file: 'example.js', line: 2, kind: 'private IPv4' }]);
});
