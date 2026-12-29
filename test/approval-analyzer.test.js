'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { analyze, diagnosticLeaves } = require('../src/approval/analyzer');
const parse = command => analyze(command, 'posix-sh');
const chain = n => Array(n).fill('uptime').join(' && ');

test('tracks complete source spans and ordered shapes without unit names', () => {
  const command = 'uptime && free -h && df -h';
  const tree = parse(command);
  assert.equal(tree.kind, 'and');
  assert.deepEqual(
    tree.operations.map(op => command.slice(op.start, op.end)),
    ['uptime', 'free -h', 'df -h']
  );
  const mixed = parse('pwd && systemctl show example.service --property=ActiveState,SubState --no-pager');
  assert.equal(mixed.operations[1].shape, 'systemctl show UNIT --property=ActiveState,SubState --no-pager');
  assert.equal(JSON.stringify(mixed).includes('example.service'), false);
  assert.equal(parse('systemctl is-failed ' + 'a'.repeat(64)).kind, 'semantic');
  assert.equal(parse(chain(8)).operations.length, 8);
});

test('built-in diagnostic leaves require a complete diagnostic-only chain', () => {
  assert.deepEqual(diagnosticLeaves('pwd && whoami && uname -r'), ['pwd', 'whoami', 'uname -r']);
  assert.equal(diagnosticLeaves('pwd'), null);
  assert.equal(diagnosticLeaves('pwd && systemctl is-enabled example.service'), null);
  assert.equal(diagnosticLeaves('pwd && date'), null);
  assert.equal(diagnosticLeaves('pwd && whoami | wc -c'), null);
});

test('unsupported inputs never yield partial operations', () => {
  for (const shell of [undefined, 'unknown', 'fish', 'bash', null])
    assert.deepEqual(analyze('uptime', shell), { kind: 'unsupported' });
  for (const input of [
    null,
    42,
    '',
    ' uptime',
    'uptime ',
    'uptime && ',
    ' && uptime',
    chain(9),
    'uptime&&pwd',
    'uptime  && pwd',
    'uptime && pwd && touch example',
    'pwd || uptime',
    'uptime | id',
    'pwd; date',
    '(pwd)',
    'pwd &',
    'pwd > out',
    'pwd # comment',
    'pwd\n',
    'pwd\t',
    'pwd\0',
    'pwd\u007f',
    'pwd\u00a0',
    '"pwd"',
    "'pwd'",
    'p\\wd',
    '$(pwd)',
    '`pwd`',
    '$HOME',
    'cat /etc/shadow',
    'systemctl show example --property=Environment --no-pager',
    'systemctl is-enabled *',
    'systemctl is-enabled ' + 'a'.repeat(65),
    'pwd && systemctl is-failed example && reboot',
    'pwd && pwd && pwd && pwd && pwd && pwd && pwd && pwd && pwd',
    'x'.repeat(4096),
    'x'.repeat(4097),
    'pwd && ' + 'x'.repeat(4096)
  ])
    assert.deepEqual(parse(input), { kind: 'unsupported' });
});

test('reject every ASCII control at every position in a supported chain', () => {
  const command = 'pwd && uptime';
  for (let i = 0; i <= command.length; i++)
    for (let code = 0; code <= 127; code++)
      if (code < 32 || code === 127)
        assert.equal(parse(command.slice(0, i) + String.fromCharCode(code) + command.slice(i)).kind, 'unsupported');
});

test('all five service shapes use only registered System One descriptors', () => {
  const { SHAPES } = require('../src/approval/systemone');
  for (const shape of SHAPES) {
    const op = parse(shape.replace('UNIT', 'example.service'));
    assert.equal(op.kind, 'semantic');
    assert.equal(op.shape, shape);
  }
});
