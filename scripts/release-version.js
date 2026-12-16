'use strict';
const fs = require('node:fs'),
  path = require('node:path');
const versionPattern = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-[0-9A-Za-z.-]+)?$/;
function releaseVersion(manifest, lock, ref = '') {
  const version = manifest.version;
  if (typeof version !== 'string' || !versionPattern.test(version)) throw Error('Invalid source package version');
  if (lock.version !== version || lock.packages?.['']?.version !== version)
    throw Error('Package and lockfile versions must match');
  if (ref.startsWith('refs/tags/') && ref !== 'refs/tags/v' + version)
    throw Error('Release tag does not match package version');
  return version;
}
if (require.main === module) {
  const root = path.resolve(__dirname, '..');
  const manifest = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'));
  const lock = JSON.parse(fs.readFileSync(path.join(root, 'package-lock.json'), 'utf8'));
  console.log(releaseVersion(manifest, lock, process.env.GITHUB_REF));
}
module.exports = { releaseVersion };
