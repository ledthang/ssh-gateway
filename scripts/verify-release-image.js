'use strict';
const { execFileSync } = require('node:child_process');
const { promotionTags } = require('./ghcr-promotion');
const { releaseVersion } = require('./release-version');
const digestPattern = /^sha256:[a-f0-9]{64}$/;
const architectures = ['amd64', 'arm64'];
function verifyReleaseImage({ image, digest, version, sha, ref, remoteRefs, readDigest, readIndex, readConfig }) {
  if (!digestPattern.test(digest) || ref !== 'refs/tags/v' + version) throw Error('Invalid release context');
  const versionTag = image + ':' + version,
    revisionTag = image + ':sha-' + sha.slice(0, 7);
  // Reuse the peeled-tag validation already used by GHCR promotion.
  promotionTags({ image, tags: [versionTag, revisionTag], ref, sha, remoteRefs });
  if (readDigest(versionTag) !== digest) throw Error('Version tag does not resolve to the scanned digest');
  if (readDigest(revisionTag) !== digest) throw Error('Revision tag does not resolve to the scanned digest');
  const index = readIndex(image + '@' + digest);
  const verified = {};
  for (const arch of architectures) {
    const matches = index.manifests?.filter(m => m.platform?.os === 'linux' && m.platform?.architecture === arch);
    if (matches?.length !== 1 || !digestPattern.test(matches[0].digest))
      throw Error('Missing or ambiguous Linux ' + arch + ' manifest');
    const child = matches[0].digest,
      config = readConfig(image + '@' + child);
    if (
      config?.os !== 'linux' ||
      config.architecture !== arch ||
      config.config?.Labels?.['org.opencontainers.image.revision'] !== sha ||
      config.config?.Labels?.['org.opencontainers.image.version'] !== version
    )
      throw Error('Unexpected image configuration for ' + arch);
    verified[arch] = child;
  }
  if (verified.amd64 === verified.arm64) throw Error('Platform manifests must be distinct');
  return verified;
}
function run(command, args) {
  return execFileSync(command, args, { encoding: 'utf8', timeout: 60000, maxBuffer: 4 * 1024 * 1024 }).trim();
}
if (require.main === module) {
  const { IMAGE: image, DIGEST: digest, VERSION: version, GITHUB_SHA: sha, GITHUB_REF: ref } = process.env;
  const sourceVersion = releaseVersion(require('../package.json'), require('../package-lock.json'), ref);
  if (sourceVersion !== version) throw Error('Release version differs from source');
  const remoteRefs = run('git', ['ls-remote', 'origin', ref, ref + '^{}']);
  const inspect = (target, ...args) => run('docker', ['buildx', 'imagetools', 'inspect', target, ...args]);
  const verified = verifyReleaseImage({
    image,
    digest,
    version,
    sha,
    ref,
    remoteRefs,
    readDigest: target => inspect(target, '--format', '{{.Manifest.Digest}}'),
    readIndex: target => JSON.parse(inspect(target, '--raw')),
    readConfig: target => JSON.parse(inspect(target, '--format', '{{json .Image}}'))
  });
  console.log('Verified release index ' + digest + ' ' + JSON.stringify(verified));
}
module.exports = { verifyReleaseImage };
