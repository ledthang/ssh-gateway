'use strict';
const test = require('node:test'),
  assert = require('node:assert/strict');
const { verifyReleaseImage } = require('../scripts/verify-release-image');
const image = 'ghcr.io/example/project',
  sha = 'a'.repeat(40),
  version = '1.2.3',
  ref = 'refs/tags/v' + version;
const digest = 'sha256:' + '1'.repeat(64),
  amd = 'sha256:' + '2'.repeat(64),
  arm = 'sha256:' + '3'.repeat(64);
function fixture() {
  const config = arch => ({
    os: 'linux',
    architecture: arch,
    config: { Labels: { 'org.opencontainers.image.revision': sha, 'org.opencontainers.image.version': version } }
  });
  const index = {
    manifests: [
      { digest: amd, platform: { os: 'linux', architecture: 'amd64' } },
      { digest: arm, platform: { os: 'linux', architecture: 'arm64' } },
      { digest: 'sha256:' + '4'.repeat(64), platform: { os: 'unknown', architecture: 'unknown' } }
    ]
  };
  const configs = { [image + '@' + amd]: config('amd64'), [image + '@' + arm]: config('arm64') };
  return {
    image,
    digest,
    version,
    sha,
    ref,
    remoteRefs: sha + '\t' + ref,
    readDigest: () => digest,
    readIndex: () => index,
    readConfig: target => configs[target],
    index,
    configs
  };
}
test('release verifies immutable index, both runtime architectures and exact source revision', () => {
  assert.deepEqual(verifyReleaseImage(fixture()), { amd64: amd, arm64: arm });
});
test('release rejects moved source tags or missing and mismatched artifact tags', () => {
  const f = fixture();
  assert.throws(() => verifyReleaseImage({ ...f, remoteRefs: 'b'.repeat(40) + '\t' + ref }), /no longer resolves/);
  assert.throws(() => verifyReleaseImage({ ...f, readDigest: () => arm }), /Version tag/);
  assert.throws(
    () => verifyReleaseImage({ ...f, readDigest: tag => (tag.endsWith(version) ? digest : arm) }),
    /Revision tag/
  );
});
test('release refuses missing or ambiguous platform and stale image configuration', () => {
  const f = fixture();
  assert.throws(
    () => verifyReleaseImage({ ...f, readIndex: () => ({ manifests: f.index.manifests.slice(0, 1) }) }),
    /arm64 manifest/
  );
  assert.throws(
    () => verifyReleaseImage({ ...f, readIndex: () => ({ manifests: [...f.index.manifests, f.index.manifests[0]] }) }),
    /amd64 manifest/
  );
  f.configs[image + '@' + arm].config.Labels['org.opencontainers.image.revision'] = 'b'.repeat(40);
  assert.throws(() => verifyReleaseImage(f), /configuration for arm64/);
  const g = fixture();
  g.configs[image + '@' + amd].config.Labels['org.opencontainers.image.version'] = '1.2.2';
  assert.throws(() => verifyReleaseImage(g), /configuration for amd64/);
});
