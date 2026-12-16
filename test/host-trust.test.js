'use strict';
const test = require('node:test'),
  assert = require('node:assert/strict'),
  fs = require('node:fs'),
  os = require('node:os'),
  path = require('node:path'),
  { execFileSync } = require('node:child_process');
const { snapshot } = require('../src/ssh/trust');
test('shared host trust rejects matching revoked or unsupported markers including custom ports', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sg-trust-test-'));
  try {
    const file = path.join(dir, 'known_hosts'),
      key = path.join(dir, 'fixture');
    execFileSync('/usr/bin/ssh-keygen', ['-q', '-t', 'ed25519', '-N', '', '-f', key]);
    const pub = fs
      .readFileSync(key + '.pub', 'utf8')
      .split(' ')
      .slice(0, 2)
      .join(' ');
    const valid = '[example.com]:2222 ' + pub + '\n';
    fs.writeFileSync(file, valid);
    const trust = snapshot(file, 'example.com', 2222);
    try {
      assert.equal(trust.keys.length, 1);
      assert.deepEqual(trust.algorithms, ['ssh-ed25519']);
    } finally {
      trust.cleanup();
    }
    assert.throws(() => snapshot(file, 'example.com', 22));
    for (const port of [22, 2223, 65535]) {
      const moved = snapshot(file, 'example.com', port, { managedPort: true });
      try {
        assert.deepEqual(moved.keys, [pub.split(' ')[1]]);
        assert.equal(
          fs.readFileSync(moved.file, 'utf8'),
          (port === 22 ? 'example.com' : '[example.com]:' + port) + ' ' + pub + '\n'
        );
      } finally {
        moved.cleanup();
      }
      assert.equal(fs.readFileSync(file, 'utf8'), valid);
    }
    assert.throws(() => snapshot(file, 'other.example.com', 2222, { managedPort: true }), /Invalid managed host trust/);
    for (const invalid of [
      '@revoked ' + valid,
      valid + valid,
      '*.example.com ' + pub + '\n',
      '[example.com]:65536 ' + pub + '\n'
    ]) {
      fs.writeFileSync(file, invalid);
      assert.throws(() => snapshot(file, 'example.com', 22, { managedPort: true }));
    }
    fs.writeFileSync(file, valid);
    for (const marker of ['@revoked', '@cert-authority']) {
      fs.writeFileSync(file, valid + marker + ' ' + valid);
      assert.throws(() => snapshot(file, 'example.com', 2222), /Unsupported or revoked/);
    }
    fs.writeFileSync(file, valid + '@revoked other.example.com ' + pub + '\n');
    const other = snapshot(file, 'example.com', 2222);
    other.cleanup();
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
