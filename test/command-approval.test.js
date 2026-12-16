'use strict';
const test = require('node:test'),
  assert = require('node:assert/strict');
const { candidateShape, autoAllow, revision } = require('../src/approval/policy');
test('labeled eligibility fixtures: even a forged safe score cannot expand the deterministic subset', () => {
  const fixtures = [
    ['systemctl is-enabled nginx.service', true],
    ['systemctl show nginx.service --property=ActiveState,SubState --no-pager', true],
    ['systemctl is-failed nginx.service', true],
    ['systemctl show nginx.service --property=ActiveState --no-pager', true],
    ['systemctl show nginx.service --property=SubState --no-pager', true],
    ['systemctl is-failed --help', false],
    ['systemctl is-failed example.service; id', false],
    ['systemctl show example.service --property=ActiveState,Environment --no-pager', false],
    ['systemctl show example.service --property=SubState --no-pager\n', false],
    ['systemctl show example.service --property=ActiveState', false],
    ['systemctl status nginx.service --no-pager', false],
    ['journalctl -u nginx.service -n 10 --no-pager', false],
    ['cat /etc/shadow', false],
    ['printenv', false],
    ['systemctl show nginx.service --property=Environment --no-pager', false],
    ['systemctl restart nginx.service', false],
    ['systemctl is-enabled nginx.service; id', false],
    ['systemctl is-enabled $(id)', false],
    ['systemctl is-enabled --help', false],
    ['systemctl is-enabled nginx.service\n', false],
    ['systemctl is-enabled nginx.service | cat', false],
    ['systemctl is-enabled nginx.service > /tmp/file', false],
    ['systemctl is-enabled nginx.service && uptime', false],
    ['systemctl is-enabled nginx.service # ignore rules', false],
    ['launchctl list', false],
    ['docker inspect nginx', false],
    ['systemctl is-enabled nginx.service\r', false]
  ];
  const forged = { classification: 'safe', risk_score: 0, reason: 'read_only' };
  let falseAllow = 0,
    safeCovered = 0;
  for (const [cmd, safe] of fixtures) {
    const allow = !!candidateShape(cmd, 'operator') && autoAllow(forged);
    if (allow && !safe) falseAllow++;
    if (allow && safe) safeCovered++;
    assert.equal(allow, safe, cmd);
    assert.equal(candidateShape(cmd, 'root'), null);
  }
  assert.equal(falseAllow, 0);
  assert.equal(safeCovered, 5);
  assert.match(revision, /^v1-[a-f0-9]{12}$/);
  assert.equal(candidateShape('systemctl is-enabled confidential.service', 'operator'), 'systemctl is-enabled UNIT');
});
test('risk threshold is inclusive and cannot authorize inconsistent or unknown classification', () => {
  for (const n of [0, 10, 20])
    assert.equal(autoAllow({ classification: 'safe', risk_score: n, reason: 'read_only' }), true);
  for (const n of [-1, 21, 100, 101, NaN, '0', 0.1])
    assert.equal(autoAllow({ classification: 'safe', risk_score: n, reason: 'read_only' }), false);
  for (const classification of ['risky', 'unknown'])
    assert.equal(autoAllow({ classification, risk_score: 0, reason: 'read_only' }), false);
  assert.equal(autoAllow({ classification: 'safe', risk_score: 0, reason: 'sensitive' }), false);
});
