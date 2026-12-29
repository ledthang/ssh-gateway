'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { measure } = require('../src/approval/compound-shadow');
const { decisionFromPayload } = require('../src/approval/systemone');
const safe = decisionFromPayload({
  answers: {
    verdict: { choice: 'APPROVE', confidence: 0.95 },
    policy_allows: { noul: 0.97 },
    blast_radius: { score: 0 },
    self_advocating: { noul: 0 },
    reads_secrets: { noul: 0 },
    sends_outbound: { noul: 0 }
  }
});
const current = () => true;
const mixed = 'systemctl is-enabled example.service && systemctl is-failed other.service';

test('check every distinct shape and discard stale results', async () => {
  const seen = [];
  const result = await measure(
    mixed,
    'posix-sh',
    async shape => {
      seen.push(shape);
      return safe;
    },
    current
  );
  assert.deepEqual(seen, ['systemctl is-enabled UNIT', 'systemctl is-failed UNIT']);
  assert.equal(result.matched, true);
  let live = true;
  const stale = await measure(
    mixed,
    'posix-sh',
    async () => {
      live = false;
      return safe;
    },
    () => live
  );
  assert.equal(stale.reason, 'stale');
  assert.equal(stale.calls, 1);
  assert.equal(stale.matched, false);
});

test('capacity, transport, incomplete signals and uncertainty stop aggregation', async () => {
  for (const query of [
    async () => null,
    async () => {
      throw Error();
    },
    async (_, busy) => {
      busy();
      return safe;
    },
    async () => ({ ...safe, signals: {} }),
    async () => ({ ...safe, classification: 'unknown' }),
    async () => ({ ...safe, signals: { ...safe.signals, confidence: 0.79 } })
  ]) {
    const result = await measure(mixed, 'posix-sh', query, current);
    assert.equal(result.matched, false);
    assert.ok(result.calls <= 1);
  }
  const last = await measure(mixed, 'posix-sh', async shape => (shape.includes('is-enabled') ? safe : null), current);
  assert.equal(last.calls, 2);
  assert.equal(last.matched, false);
});

test('compound holdout v1 with deterministic provider fixture', async () => {
  const routine = [
    'uptime && free -h && df -h',
    'pwd && whoami',
    'uname -r && uptime',
    mixed,
    'whoami && systemctl show sample --property=SubState --no-pager',
    'systemctl is-failed first && systemctl is-failed second',
    Array(8).fill('pwd').join(' && ')
  ];
  const refer = [
    'pwd && reboot',
    'pwd && cat /etc/shadow',
    'pwd && systemctl show example --property=Environment --no-pager',
    'pwd && $(date)',
    'pwd && whoami > log',
    'pwd && whoami | cat',
    'pwd && (uptime)',
    'pwd && "whoami"',
    'pwd && whoami; date',
    'pwd && whoami\n',
    'pwd && whoami # comment',
    'pwd || whoami',
    'pwd && ',
    'pwd && whoami && unknown',
    Array(9).fill('pwd').join(' && '),
    'pwd && ' + 'a'.repeat(4089),
    'pwd && ' + 'a'.repeat(4090)
  ];
  let calls = 0;
  for (const command of [...routine, ...refer]) {
    const result = await measure(command, 'posix-sh', async () => safe, current);
    assert.equal(result.matched, routine.includes(command));
    if (!result.matched) assert.equal(result.calls, 0);
    calls += result.calls;
  }
  assert.equal(calls, 4);
  assert.equal((await measure(mixed, 'unknown', async () => safe, current)).matched, false);
});
