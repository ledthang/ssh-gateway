'use strict';
const test = require('node:test'),
  assert = require('node:assert/strict');
const { promotionTags } = require('../scripts/ghcr-promotion');
const image = 'ghcr.io/example/project',
  old = 'a'.repeat(40),
  current = 'b'.repeat(40);
const tag = name => image + ':' + name;
const main = 'refs/heads/main',
  release = 'refs/tags/v1.2.3';
const refs = (...rows) => rows.map(([sha, name]) => sha + '\t' + name).join('\n');
test('out-of-order main runs retain revision tags but cannot regress latest', () => {
  for (const sha of [current, old]) {
    const revision = tag('sha-' + sha.slice(0, 7));
    const result = promotionTags({
      image,
      tags: [tag('latest'), revision],
      ref: main,
      sha,
      remoteRefs: refs([current, main])
    });
    assert.deepEqual(result.allowed, sha === current ? [tag('latest'), revision] : [revision]);
    assert.deepEqual(result.skipped, sha === current ? [] : [tag('latest')]);
  }
});
test('older release tags cannot regress minor aliases or main latest', () => {
  const tags = [tag('1.2.3'), tag('1.2'), tag('sha-aaaaaaa'), tag('latest')];
  const args = { image, tags, ref: release, sha: old };
  const currentRefs = refs([current, main], [old, release], [current, 'refs/tags/v1.2.10']);
  assert.deepEqual(promotionTags({ ...args, remoteRefs: currentRefs }), {
    allowed: [tag('1.2.3'), tag('sha-aaaaaaa')],
    skipped: [tag('1.2'), tag('latest')]
  });
  assert.deepEqual(
    promotionTags({ ...args, remoteRefs: refs([old, release], [current, 'refs/tags/v1.2.10-rc.1']) }).allowed,
    tags.slice(0, 3)
  );
  assert.throws(() => promotionTags({ ...args, remoteRefs: refs([current, release]) }), /no longer resolves/);
});
test('annotated tags are resolved to their peeled commit; missing refs fail', () => {
  const args = { image, tags: [tag('1.2.3'), tag('sha-aaaaaaa')], ref: release, sha: old };
  assert.equal(
    promotionTags({ ...args, remoteRefs: refs([current, release], [old, release + '^{}']) }).allowed.length,
    2
  );
  assert.throws(() => promotionTags({ ...args, remoteRefs: '' }), /no longer resolves/);
  assert.throws(() => promotionTags({ ...args, ref: main, remoteRefs: '' }), /Cannot verify/);
});
