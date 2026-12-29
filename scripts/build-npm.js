'use strict';
const fs = require('node:fs'),
  path = require('node:path'),
  os = require('node:os');
const { spawnSync } = require('node:child_process'),
  { createHash } = require('node:crypto');
const ROOT = path.resolve(__dirname, '..'),
  NAME = '@ledthang/ssh-gateway';
const runtime = [
  'server.js',
  'app.html',
  'ui.html',
  'login.html',
  'favicon.svg',
  'LICENSE',
  'README.md',
  'THIRD_PARTY_NOTICES.md',
  'COMMAND_APPROVAL.md',
  'bin/ssh-gateway.js',
  'bin/reset-admin.js',
  'bin/audit-retention.js'
];
function build(output) {
  const dest = path.resolve(output);
  fs.mkdirSync(dest, { recursive: true });
  if (fs.readdirSync(dest).length) throw Error('Package output directory must be empty');
  const staging = fs.mkdtempSync(path.join(os.tmpdir(), 'ssh-gateway-npm-'));
  try {
    const manifest = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
    const lock = JSON.parse(fs.readFileSync(path.join(ROOT, 'package-lock.json'), 'utf8'));
    if (!manifest.private || manifest.version !== lock.version || manifest.version !== lock.packages[''].version)
      throw Error('Private source package and lockfile version mismatch');
    if (!/^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/.test(manifest.version)) throw Error('Unsupported release version');
    const expected = new Set();
    function copy(rel) {
      const source = path.join(ROOT, rel),
        target = path.join(staging, rel);
      if (!fs.lstatSync(source).isFile() || fs.lstatSync(source).isSymbolicLink())
        throw Error('Unexpected runtime file: ' + rel);
      fs.mkdirSync(path.dirname(target), { recursive: true });
      fs.copyFileSync(source, target);
      expected.add(rel);
    }
    function walk(dir, pattern) {
      for (const item of fs.readdirSync(path.join(ROOT, dir), { withFileTypes: true })) {
        const rel = dir + '/' + item.name;
        if (item.isSymbolicLink()) throw Error('Unexpected runtime symlink: ' + rel);
        if (item.isDirectory()) walk(rel, pattern);
        else if (item.isFile() && pattern.test(item.name)) copy(rel);
        else throw Error('Unexpected runtime entry: ' + rel);
      }
    }
    runtime.forEach(copy);
    walk('src', /\.js$/);
    walk('public', /\.(mjs|css|svg|png|woff2?)$/);
    walk('docs', /\.md$/);
    const bin = { 'ssh-gateway': 'bin/ssh-gateway.js' };
    const pkg = {
      name: NAME,
      version: manifest.version,
      description: manifest.description,
      license: manifest.license,
      repository: manifest.repository,
      bugs: manifest.bugs,
      homepage: manifest.homepage,
      engines: manifest.engines,
      os: ['linux'],
      bin,
      dependencies: manifest.dependencies,
      publishConfig: { access: 'public', registry: 'https://registry.npmjs.org/' }
    };
    // The source lock stays unchanged; only production dependencies are shipped.
    lock.name = NAME;
    lock.packages[''] = {
      name: NAME,
      version: pkg.version,
      license: pkg.license,
      dependencies: pkg.dependencies,
      engines: pkg.engines,
      os: pkg.os,
      bin
    };
    for (const [key, value] of Object.entries(lock.packages)) if (key && value.dev === true) delete lock.packages[key];
    for (const [file, value] of [
      ['package.json', pkg],
      ['npm-shrinkwrap.json', lock]
    ]) {
      fs.writeFileSync(path.join(staging, file), JSON.stringify(value, null, 2) + '\n');
      expected.add(file);
    }
    fs.chmodSync(path.join(staging, bin['ssh-gateway']), 0o755);
    const result = spawnSync('npm', ['pack', '--ignore-scripts', '--json', '--pack-destination', dest], {
      cwd: staging,
      encoding: 'utf8'
    });
    if (result.status !== 0) throw Error('npm pack failed: ' + result.stderr);
    const [packed] = JSON.parse(result.stdout);
    const actual = new Set(packed.files.map(file => file.path));
    if (actual.size !== expected.size || [...expected].some(file => !actual.has(file)))
      throw Error('Packed file allowlist mismatch: ' + [...actual].filter(file => !expected.has(file)).join(', '));
    const file = path.join(dest, packed.filename);
    const integrity = 'sha512-' + createHash('sha512').update(fs.readFileSync(file)).digest('base64');
    if (integrity !== packed.integrity) throw Error('Packed integrity mismatch');
    fs.writeFileSync(
      path.join(dest, 'SHA512SUMS'),
      createHash('sha512').update(fs.readFileSync(file)).digest('hex') + '  ' + packed.filename + '\n'
    );
    console.log(
      JSON.stringify({ name: pkg.name, version: pkg.version, file: packed.filename, integrity, files: actual.size })
    );
  } finally {
    fs.rmSync(staging, { recursive: true, force: true });
  }
}
if (require.main === module) {
  if (process.argv.length !== 3) throw Error('Usage: node scripts/build-npm.js EMPTY_OUTPUT_DIRECTORY');
  build(process.argv[2]);
}
module.exports = { build };
