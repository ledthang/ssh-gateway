'use strict';
const fs = require('node:fs');
const stable = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/;
const shaPattern = /^[a-f0-9]{40}$/;
function promotionTags({ image, tags, ref, sha, remoteRefs }) {
  if (!shaPattern.test(sha) || !image) throw Error('Invalid promotion context');
  const refs = new Map();
  for (const line of remoteRefs.trim().split('\n')) {
    if (!line) continue;
    const [value, name, ...extra] = line.split(/\s+/);
    if (!shaPattern.test(value) || !name || extra.length || refs.has(name)) throw Error('Invalid remote ref snapshot');
    refs.set(name, value);
  }
  const main = ref === 'refs/heads/main';
  const tag = ref.startsWith('refs/tags/v') ? ref.slice('refs/tags/v'.length) : null;
  if (!main && !tag) throw Error('Unsupported publication ref');
  if (main && !refs.has(ref)) throw Error('Cannot verify current main revision');
  if (tag && (refs.get(ref + '^{}') || refs.get(ref)) !== sha)
    throw Error('Release tag no longer resolves to candidate revision');
  const version = tag && tag.match(stable);
  const minor = version ? version[1] + '.' + version[2] : null;
  const newerPatch =
    version &&
    [...refs.keys()].some(name => {
      if (!name.startsWith('refs/tags/v')) return false;
      const candidate = name.slice('refs/tags/v'.length).match(stable);
      return (
        candidate &&
        candidate[1] === version[1] &&
        candidate[2] === version[2] &&
        BigInt(candidate[3]) > BigInt(version[3])
      );
    });
  const allowed = [],
    skipped = [];
  for (const full of tags) {
    if (!full.startsWith(image + ':')) throw Error('Unexpected image tag');
    const name = full.slice(image.length + 1);
    if (/^sha-[a-f0-9]{7,40}$/.test(name) && sha.startsWith(name.slice(4))) {
      allowed.push(full);
      continue;
    }
    if (name === 'latest') {
      if (main && refs.get(ref) === sha) allowed.push(full);
      else skipped.push(full);
      continue;
    }
    if (tag && name === tag) {
      allowed.push(full);
      continue;
    }
    if (minor && name === minor) {
      if (newerPatch) skipped.push(full);
      else allowed.push(full);
      continue;
    }
    throw Error('Unexpected promotion tag: ' + name);
  }
  if (!allowed.some(t => t.startsWith(image + ':sha-'))) throw Error('Missing revision tag');
  return { allowed, skipped };
}
if (require.main === module) {
  const result = promotionTags({
    image: process.env.IMAGE,
    tags: process.env.TAGS.split('\n').filter(Boolean),
    ref: process.env.GITHUB_REF,
    sha: process.env.GITHUB_SHA,
    remoteRefs: fs.readFileSync(process.argv[2], 'utf8')
  });
  for (const tag of result.skipped) console.error('Skipping superseded mutable alias: ' + tag);
  console.log(result.allowed.join('\n'));
}
module.exports = { promotionTags };
