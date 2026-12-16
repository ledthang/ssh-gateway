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

// Report only a category and diff line number, never the potentially private value.
function inspect(diff) {
  const findings = [];
  let hunk = false;
  for (const [index, line] of diff.split('\n').entries()) {
    if (line.startsWith('diff --git ')) hunk = false;
    if (line.startsWith('@@ ')) hunk = true;
    if (!hunk || !line.startsWith('+')) continue;
    const added = line.slice(1);
    if ([...added.matchAll(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g)].some(m => privateIPv4(m[0])))
      findings.push({ line: index + 1, category: 'private IPv4' });
    if (/\b(?:[a-z0-9][a-z0-9-]*\.)+(?:internal|local|lan|home\.arpa)\b/i.test(added))
      findings.push({ line: index + 1, category: 'private DNS suffix' });
  }
  return findings;
}

function run(base) {
  if (!base || /^0+$/.test(base)) base = 'HEAD^';
  else if (!/^[a-f0-9]{40}$/i.test(base)) throw Error('Expected an exact base commit SHA');
  const diff = execFileSync('git', ['diff', '--no-ext-diff', '--no-renames', '--unified=0', base, 'HEAD', '--'], {
    encoding: 'utf8',
    maxBuffer: 32 * 1024 * 1024
  });
  const findings = inspect(diff);
  for (const finding of findings)
    console.error('Public-data scan: ' + finding.category + ' at diff line ' + finding.line);
  if (findings.length) process.exitCode = 1;
  else console.log('Public-data scan: no matching private literals in added text');
}

if (require.main === module) run(process.argv[2]);
module.exports = { inspect, privateIPv4 };
