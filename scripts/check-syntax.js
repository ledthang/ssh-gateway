'use strict';
const fs = require('node:fs'),
  path = require('node:path'),
  { spawnSync } = require('node:child_process');
const root = path.resolve(__dirname, '..');
function walk(dir) {
  return fs
    .readdirSync(dir, { withFileTypes: true })
    .flatMap(e =>
      e.isDirectory() ? walk(path.join(dir, e.name)) : /\.(js|cjs|mjs)$/.test(e.name) ? [path.join(dir, e.name)] : []
    );
}
const files = [
  ...fs.readdirSync(root).filter(f => /\.js$/.test(f)),
  ...['src', 'public', 'scripts', 'bin', 'test', 'e2e'].flatMap(d => walk(path.join(root, d)))
];
for (const file of files) {
  const result = spawnSync(process.execPath, ['--check', path.resolve(root, file)], { stdio: 'inherit' });
  if (result.status !== 0) process.exit(result.status || 1);
}
console.log('Syntax checked ' + files.length + ' files.');
