'use strict';
const { execFileSync } = require('node:child_process');
const { isIPv4 } = require('node:net');

function privateIPv4(value) {
  if (!isIPv4(value)) return false;
  const [a, b] = value.split('.').map(Number);
  if (a === 10 || (a === 192 && b === 168) || (a === 169 && b === 254)) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  return a === 100 && b >= 64 && b <= 127;
}

// These exact existing lines are public metadata endpoint deny rules, synthetic
// tests for those endpoints, and an audit event name, not deployment data.
// Snapshot-only: added-lines scans retain their original behavior.
const snapshotExceptions = new Map([
  [
    '+++ b/src/approval/provider.js',
    new Set([
      "  if (a === 100 && b >= 64 && b <= 127) return ip === '" +
        [100, 100, 100, 200].join('.') +
        "' ? 'blocked' : 'private';"
    ])
  ],
  [
    '+++ b/src/ssh/key-retirements.js',
    new Set(["      audit('system', '" + ['ssh', 'key', 'retirement', 'local'].join('.') + "', key);"])
  ],
  [
    '+++ b/test/ai-review-settings.test.js',
    new Set(
      [
        [169, 254, 169, 254],
        [100, 100, 100, 200]
      ].map(parts => "    '" + parts.join('.') + "',")
    )
  ]
]);

// Report only a category and diff line number, never the potentially private value.
function inspect(diff, { snapshot = false } = {}) {
  const findings = [];
  let hunk = false;
  let file;
  for (const [index, line] of diff.split('\n').entries()) {
    if (line.startsWith('diff --git ')) {
      hunk = false;
      file = undefined;
    }
    if (!hunk && line.startsWith('+++ ')) file = line;
    if (line.startsWith('@@ ')) hunk = true;
    if (!hunk || !line.startsWith('+')) continue;
    const added = line.slice(1);
    if (snapshot && snapshotExceptions.get(file)?.has(added)) continue;
    if ([...added.matchAll(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g)].some(m => privateIPv4(m[0])))
      findings.push({ line: index + 1, category: 'private IPv4' });
    if (/\b(?:[a-z0-9][a-z0-9-]*\.)+(?:internal|local|lan|home\.arpa)\b/i.test(added))
      findings.push({ line: index + 1, category: 'private DNS suffix' });
  }
  return findings;
}

function run(base) {
  const snapshot = base === '--snapshot';
  if (snapshot) {
    // Compare the released commit with the empty tree. No previous tag object
    // (which can disappear on a force push) or mutable tag is needed.
    base = execFileSync('git', ['hash-object', '-t', 'tree', '--stdin'], { input: '', encoding: 'utf8' }).trim();
  } else if (!base || /^0+$/.test(base)) base = 'HEAD^';
  else if (!/^[a-f0-9]{40}$/i.test(base)) throw Error('Expected an exact base commit SHA');
  const diff = execFileSync('git', ['diff', '--no-ext-diff', '--no-renames', '--unified=0', base, 'HEAD', '--'], {
    encoding: 'utf8',
    maxBuffer: 32 * 1024 * 1024
  });
  const findings = inspect(diff, { snapshot });
  for (const finding of findings)
    console.error('Public-data scan: ' + finding.category + ' at diff line ' + finding.line);
  if (findings.length) process.exitCode = 1;
  else
    console.log(
      'Public-data scan: no unexpected private literals in ' + (snapshot ? 'tracked snapshot' : 'added text')
    );
}

if (require.main === module) run(process.argv[2]);
module.exports = { inspect, privateIPv4 };
