'use strict';

// A match describes syntax, never permission or an executable plan.
const { candidateShape } = require('./policy');
const diagnostics = new Map([
  ['uptime', 'uptime'],
  ['free -h', 'memory-human'],
  ['df -h', 'disk-human'],
  ['pwd', 'working-directory'],
  ['whoami', 'effective-user'],
  ['uname -r', 'kernel-release']
]);
const unsupported = Object.freeze({ kind: 'unsupported' });

function analyze(command, shell) {
  if (shell !== 'posix-sh' || typeof command !== 'string' || !command.length || command.length > 4096)
    return unsupported;
  // Deliberately exclude quoting, expansions, globbing, redirection and comments.
  const word = /[A-Za-z0-9_@.,=-]{1,64}/y;
  const operations = [];
  let cursor = 0;
  while (cursor < command.length) {
    if (operations.length === 8) return unsupported;
    const start = cursor;
    let argc = 0;
    for (;;) {
      word.lastIndex = cursor;
      if (++argc > 5 || !word.test(command)) return unsupported;
      cursor = word.lastIndex;
      if (cursor === command.length || command.startsWith(' && ', cursor)) break;
      if (command[cursor++] !== ' ') return unsupported;
    }
    const literal = command.slice(start, cursor);
    const diagnostic = diagnostics.get(literal);
    // The placeholder selects shape recognition only. No principal is authorized here.
    const shape = diagnostic || candidateShape(literal, 'operator');
    if (!shape) return unsupported;
    operations.push({ kind: diagnostic ? 'diagnostic' : 'semantic', shape, start, end: cursor });
    if (cursor === command.length) break;
    cursor += 4;
    if (cursor === command.length) return unsupported;
  }
  return operations.length === 1 ? operations[0] : { kind: 'and', operations };
}

// Only complete chains of exact diagnostic leaves are eligible for built-in policy.
function diagnosticLeaves(command) {
  const tree = analyze(command, 'posix-sh');
  if (tree.kind !== 'and' || !tree.operations.every(op => op.kind === 'diagnostic')) return null;
  return tree.operations.map(op => command.slice(op.start, op.end));
}

module.exports = { analyze, diagnosticLeaves };
