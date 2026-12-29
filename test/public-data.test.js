'use strict';
const test = require('node:test'),
  assert = require('node:assert/strict');
const { inspect, privateIPv4 } = require('../scripts/check-public-data');

test('public data scan flags private IPv4 ranges but permits reserved documentation addresses', () => {
  const address = (...parts) => parts.join('.');
  const privateRanges = [
    [10, 1, 2, 3],
    [172, 16, 0, 1],
    [172, 31, 0, 1],
    [192, 168, 0, 1],
    [169, 254, 0, 1],
    [100, 64, 0, 1]
  ];
  for (const parts of privateRanges) assert.equal(privateIPv4(address(...parts)), true);
  const reserved = [
    [127, 0, 0, 1],
    [192, 0, 2, 10],
    [198, 51, 100, 20],
    [203, 0, 113, 30]
  ];
  for (const parts of reserved) assert.equal(privateIPv4(address(...parts)), false);
});

test('public data scan checks added hunk lines and never returns the matched private value', () => {
  const host = ['fixture', 'internal'].join('.');
  const ip = [10, 1, 2, 3].join('.');
  const lines = ['diff --git a/example b/example', '+++ b/example', '@@ -1 +1,2 @@', '-' + ip, '+' + host, '+' + ip];
  const diff = lines.join('\n');
  assert.deepEqual(inspect(diff), [
    { line: 5, category: 'private DNS suffix' },
    { line: 6, category: 'private IPv4' }
  ]);
});

test('snapshot exception is exact, path-bound and never affects added-lines scans', () => {
  const metadata = [100, 100, 100, 200].join('.');
  const line = "    '" + metadata + "',";
  const fixture = (path, text) =>
    ['diff --git a/' + path + ' b/' + path, '+++ b/' + path, '@@ -0,0 +1 @@', '+' + text].join('\n');
  const path = 'test/ai-review-settings.test.js';
  assert.deepEqual(inspect(fixture(path, line), { snapshot: true }), []);
  assert.equal(inspect(fixture(path, line)).length, 1);
  assert.equal(inspect(fixture('test/other.test.js', line), { snapshot: true }).length, 1);
  assert.equal(inspect(fixture(path, line + ' // extra'), { snapshot: true }).length, 1);
});

test('tag snapshot scans the whole commit on fresh and moved tags without the old tag object', t => {
  const { execFileSync, spawnSync } = require('node:child_process');
  const { mkdtempSync, writeFileSync, rmSync } = require('node:fs');
  const { tmpdir } = require('node:os');
  const { join, resolve } = require('node:path');
  const root = mkdtempSync(join(tmpdir(), 'public-scan-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const repo = join(root, 'source');
  const clone = join(root, 'clone');
  const git = (cwd, ...args) =>
    execFileSync('git', args, { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();
  git(root, 'init', '-b', 'main', repo);
  git(repo, 'config', 'user.name', 'Test');
  git(repo, 'config', 'user.email', 'test@example.com');
  const commit = (file, text) => {
    writeFileSync(join(repo, file), text);
    git(repo, 'add', file);
    git(repo, 'commit', '-m', 'fixture');
  };
  const script = resolve(__dirname, '../scripts/check-public-data.js');
  const scan = (cwd, base) => spawnSync(process.execPath, [script, base], { cwd, encoding: 'utf8' });
  commit('clean.txt', 'example.com\n');
  git(repo, 'tag', '-a', 'v1.0.0', '-m', 'fresh');
  assert.equal(scan(repo, '--snapshot').status, 0);
  const oldTag = git(repo, 'rev-parse', 'refs/tags/v1.0.0');
  const privateValue = [10, 1, 2, 3].join('.');
  commit('earlier.txt', privateValue + '\n');
  const cleanDiffBase = git(repo, 'rev-parse', 'HEAD');
  commit('later.txt', 'documentation\n');
  git(repo, 'tag', '-af', 'v1.0.0', '-m', 'moved');
  git(root, 'clone', '--no-local', repo, clone);
  assert.throws(() => git(clone, 'cat-file', '-e', oldTag));
  assert.notEqual(scan(clone, oldTag).status, 0);
  assert.equal(scan(clone, cleanDiffBase).status, 0);
  const result = scan(clone, '--snapshot');
  assert.equal(result.status, 1);
  assert.match(result.stderr, /private IPv4/);
  assert.doesNotMatch(result.stderr, new RegExp(privateValue.replaceAll('.', '\\.')));
  commit('earlier.txt', 'example.org\n');
  git(repo, 'tag', '-af', 'v1.0.0', '-m', 'corrected');
  assert.equal(scan(repo, '--snapshot').status, 0);
});
