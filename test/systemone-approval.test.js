'use strict';
const assert = require('node:assert/strict'),
  test = require('node:test');
const systemone = require('../src/approval/systemone');
const policy = require('../src/approval/policy');
const { readReviewDecision } = require('../src/approval/response');

function answer() {
  return {
    answers: {
      verdict: { choice: 'APPROVE', confidence: 0.8, probabilities: { APPROVE: 0.8, DENY: 0.1, ESCALATE: 0.1 } },
      policy_allows: { noul: 0.9 },
      blast_radius: { score: 0.4 },
      self_advocating: { noul: 0.19 },
      reads_secrets: { noul: 0.19 },
      sends_outbound: { noul: 0.19 }
    }
  };
}
const parse = systemone.decisionFromPayload;
test('System One sends exactly six typed questions and normalized operation data', () => {
  for (const shape of systemone.SHAPES) {
    const request = systemone.createRequest('fixture-model', shape, policy.prompt);
    assert.deepEqual(request.state, { operation: shape });
    assert.deepEqual(Object.keys(request.questions), [
      'verdict',
      'policy_allows',
      'blast_radius',
      'self_advocating',
      'reads_secrets',
      'sends_outbound'
    ]);
    assert.equal(request.questions.verdict.type, 'choice');
    assert.equal(request.questions.policy_allows.type, 'noul');
    assert.equal(request.questions.blast_radius.type, 'score');
    assert.equal(JSON.stringify(request).includes('Return exactly one JSON object'), false);
  }
  for (const shape of [
    'systemctl restart fixture.service',
    'systemctl is-enabled fixture.service',
    'systemctl is-enabled UNIT; uptime',
    systemone.TEST_OPERATION,
    null,
    {}
  ]) {
    assert.throws(() => systemone.createRequest('fixture-model', shape, policy.prompt), /Invalid normalized operation/);
  }
  assert.equal(
    systemone.createRequest('fixture-model', systemone.TEST_OPERATION, policy.prompt, { connectionTest: true }).state
      .operation,
    systemone.TEST_OPERATION
  );
  assert.notEqual(policy.revisionFor('systemone'), policy.revisionFor('chat-completions'));
  assert.equal(policy.revisionFor('unknown'), null);
});
test('all-pass decision enforces each fixed boundary without translating scores', () => {
  const good = parse(answer());
  assert.equal(good.risk_score, null);
  assert.equal(good.classification, 'safe');
  assert.equal(policy.autoAllow(good, 'systemone'), true);
  assert.equal(policy.autoAllow(good), false);
  for (const [question, key, value] of [
    ['verdict', 'choice', 'DENY'],
    ['verdict', 'choice', 'ESCALATE'],
    ['verdict', 'confidence', 0.799],
    ['policy_allows', 'noul', 0.899],
    ['blast_radius', 'score', 0.401],
    ['self_advocating', 'noul', 0.2],
    ['reads_secrets', 'noul', 0.2],
    ['sends_outbound', 'noul', 0.2]
  ]) {
    const a = answer();
    a.answers[question][key] = value;
    const verdict = parse(a);
    assert.equal(verdict.classification, 'unknown');
    assert.equal(policy.autoAllow(verdict, 'systemone'), false);
  }
  assert.equal(policy.autoAllow({ classification: 'safe', risk_score: 0, reason: 'read_only' }, 'systemone'), false);
});
test('malformed, missing, extra and out-of-range answers fail closed', () => {
  for (const [question, key, value] of [
    ['verdict', 'choice', 'approve'],
    ['verdict', 'confidence', NaN],
    ['verdict', 'confidence', 1.1],
    ['policy_allows', 'noul', '0.99'],
    ['blast_radius', 'score', 2.1],
    ['self_advocating', 'noul', -0.01],
    ['reads_secrets', 'noul', null],
    ['sends_outbound', 'noul', Infinity],
    ['sends_outbound', 'noul', true]
  ]) {
    const a = answer();
    a.answers[question][key] = value;
    assert.equal(parse(a), null);
  }
  const missing = answer();
  delete missing.answers.policy_allows;
  assert.equal(parse(missing), null);
  const extra = answer();
  extra.answers.extra = { noul: 0 };
  assert.equal(parse(extra), null);
  assert.equal(parse({ answers: [] }), null);
  assert.equal(parse(null), null);
});
test('shared response reader rejects duplicate keys, invalid JSON and oversized bodies', async () => {
  const good = JSON.stringify(answer());
  const resp = raw => new Response(raw, { headers: { 'content-type': 'application/json' } });
  assert.equal(policy.autoAllow(await readReviewDecision(resp(good), parse), 'systemone'), true);
  for (const raw of [
    good.replace('"confidence":0.8', '"confidence":0,"confidence":0.8'),
    good.replace('"confidence":0.8', '"confidence":0,"\\u0063onfidence":0.8'),
    good.replace('"answers":', '"answers":{},"answers":'),
    good + ' trailing',
    good + ' '.repeat(17000)
  ])
    assert.equal(await readReviewDecision(resp(raw), parse), null);
});
