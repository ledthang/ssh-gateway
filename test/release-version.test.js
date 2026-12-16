'use strict';
const test = require('node:test'),
  assert = require('node:assert/strict');
const { releaseVersion } = require('../scripts/release-version');
const manifest = { version: '0.6.1' },
  lock = { version: '0.6.1', packages: { '': { version: '0.6.1' } } };
test('source and both lock versions are checked for every run', () => {
  assert.equal(releaseVersion(manifest, lock, 'refs/heads/main'), '0.6.1');
  assert.equal(releaseVersion(manifest, lock, 'refs/pull/1/merge'), '0.6.1');
  assert.throws(() => releaseVersion(manifest, { ...lock, version: '0.6.0' }), /must match/);
  assert.throws(() => releaseVersion(manifest, { ...lock, packages: { '': { version: '0.6.0' } } }), /must match/);
  assert.throws(() => releaseVersion(manifest, { version: '0.6.1' }), /must match/);
  assert.throws(() => releaseVersion({ version: '0.06.1' }, lock), /Invalid source/);
});
test('tag publication requires the exact source version', () => {
  assert.equal(releaseVersion(manifest, lock, 'refs/tags/v0.6.1'), '0.6.1');
  for (const ref of ['refs/tags/v0.6.0', 'refs/tags/v0.6.2', 'refs/tags/v0.6.1-rc.1', 'refs/tags/0.6.1'])
    assert.throws(() => releaseVersion(manifest, lock, ref), /does not match/);
  const version = '0.6.1-rc.1';
  assert.equal(
    releaseVersion({ version }, { version, packages: { '': { version } } }, 'refs/tags/v' + version),
    version
  );
});
