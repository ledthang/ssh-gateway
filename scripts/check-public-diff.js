'use strict';
const { execFileSync } = require('node:child_process');

const ipv4 = /\b(?:10|172|192)\.\d{1,3}\.\d{1,3}\.\d{1,3}\b/g;
const internalName = /\b(?:[a-z0-9][a-z0-9-]*\.)+(?:internal|local|lan|home\.arpa)\b/gi;

function findings(line) {
  // Explicitly reviewed synthetic fixtures only. Never use this to allow real deployment values.
  if (line.includes('public-fixture:')) return [];
  const kinds = new Set();
  for (const [address] of line.matchAll(ipv4)) {
    const octets = address.split('.').map(Number);
    if (octets.some(n => n > 255)) continue;
    if (
      octets[0] === 10 ||
      (octets[0] === 172 && octets[1] >= 16 && octets[1] <= 31) ||
      (octets[0] === 192 && octets[1] === 168)
    )
      kinds.add('private IPv4');
  }
  if ([...line.matchAll(internalName)].length) kinds.add('local DNS name');
  return [...kinds];
}

function scanDiff(diff) {
  let file = '',
    line = 0;
  const issues = [];
  for (const entry of diff.split('\n')) {
    if (entry.startsWith('diff --git ')) {
      file = '';
      line = 0;
    } else if (entry.startsWith('+++ b/')) file = entry.slice(6);
    else if (entry.startsWith('@@ ')) line = Number(/\+(\d+)/.exec(entry)?.[1] ?? 0);
    else if (file && line && entry.startsWith('+')) {
      for (const kind of findings(entry.slice(1))) issues.push({ file, line, kind });
      line++;
    } else if (file && line && entry.startsWith(' ')) line++;
  }
  return issues;
}

function main(base, head) {
  if (![base, head].every(ref => /^[a-f0-9]{40}$/.test(ref))) throw Error('Expected full Git commit SHAs');
  const diff = execFileSync('git', ['diff', '--no-ext-diff', '--no-color', '--unified=0', base, head, '--'], {
    encoding: 'utf8',
    maxBuffer: 32 * 1024 * 1024
  });
  const issues = scanDiff(diff);
  // Do not echo the suspect value or source line into a public CI log.
  for (const issue of issues) console.error(issue.file + ':' + issue.line + ': ' + issue.kind);
  if (issues.length) process.exitCode = 1;
}

if (require.main === module) main(process.argv[2], process.argv[3]);
module.exports = { findings, scanDiff };
