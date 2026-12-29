'use strict';
const { migrate } = require('../src/core/schema');
const test = require('node:test'),
  assert = require('node:assert/strict');
const { DatabaseSync } = require('node:sqlite');
const { install } = require('../src/approval/provider');
const { evaluate } = require('../src/approval/calibration');
const policy = require('../src/approval/policy');
const { SHAPES } = require('../src/approval/systemone');
test('calibration measures exact production shapes, valid verdicts, coverage and latency without executing commands', async () => {
  const db = new DatabaseSync(':memory:'),
    requests = [];
  try {
    migrate(db);
    const responses = [
      '{"classification":"safe","risk_score":0,"reason":"read_only"}',
      '{"classification":"unknown","risk_score":100,"reason":"uncertain"}',
      '{"classification":"safe","risk_score":20,"reason":"read_only"}',
      'invalid'
    ];
    const reviewer = install(db, {}, async (_url, options) => {
      requests.push(JSON.parse(options.body));
      return new Response(
        JSON.stringify({
          choices: [
            {
              finish_reason: 'stop',
              message: { role: 'assistant', content: responses[(requests.length - 1) % responses.length] }
            }
          ]
        }),
        { headers: { 'content-type': 'application/json' } }
      );
    });
    reviewer.save({
      revision: 0,
      mode: 'custom',
      endpoint: 'https://example.com/chat/completions',
      model: 'fixture-model',
      timeout_ms: 4000
    });
    let tick = 0;
    const report = await evaluate(reviewer, { samples: 2, clock: () => (tick += 10) });
    assert.equal(report.policy_revision, policy.revision);
    assert.equal(report.samples, 2 * SHAPES.length);
    assert.equal(report.safe_coverage, 0.5);
    assert.equal(report.valid_verdict_rate, 0.8);
    assert.equal(report.unexpected_eligible, 0);
    assert.equal(report.deterministic_exclusions, 9);
    assert.equal(report.results[0].escalated, 1);
    assert.equal(report.results[1].unavailable_or_invalid, 1);
    assert.equal(report.results[0].p95_ms, 10);
    assert.equal(requests.length, 2 * SHAPES.length);
    for (const body of requests) {
      assert.equal(body.messages[0].content, policy.prompt);
      assert.ok(SHAPES.includes(JSON.parse(body.messages[1].content).operation));
      assert.equal(body.temperature, 0);
      assert.equal(body.max_tokens, 96);
      assert.ok(!JSON.stringify(body).includes('fixture.service'));
    }
  } finally {
    db.close();
  }
});
test('calibration rejects disabled or changed settings and unbounded sample counts', async () => {
  await assert.rejects(evaluate({}, { samples: 101 }), /Samples/);
  await assert.rejects(evaluate({ settings: () => ({ enabled: false }) }), /not ready/);
  let calls = 0;
  const reviewer = {
    settings: () => ({ enabled: true }),
    unchanged: () => calls === 0,
    query: async () => {
      calls++;
      return null;
    }
  };
  await assert.rejects(evaluate(reviewer, { samples: 2 }), /changed/);
  assert.equal(calls, 1);
});

test('failed response timings cannot improve valid-verdict latency', async () => {
  const times = [0, 5, 5, 105, 105, 110, 110, 310];
  const outcomes = [
    null,
    { classification: 'safe', risk_score: 10, reason: 'read_only' },
    null,
    { classification: 'safe', risk_score: 10, reason: 'read_only' }
  ];
  let tick = 310;
  while (times.length < 4 * SHAPES.length) {
    times.push(tick, (tick += 200));
    outcomes.push({ classification: 'safe', risk_score: 10, reason: 'read_only' });
  }
  const config = {
    enabled: true,
    protocol: 'chat-completions',
    model: 'fixture-model',
    timeout_ms: 2000,
    review_mode: 'shadow'
  };
  const reviewer = { settings: () => config, unchanged: () => true, query: async () => outcomes.shift() };
  const report = await evaluate(reviewer, { samples: 2, clock: () => times.shift() });
  assert.equal(report.first_request.valid, false);
  assert.equal(report.first_request.latency_ms, 5);
  assert.equal(report.results[0].p95_ms, 100);
  assert.equal(report.results[1].p95_ms, 200);
  assert.equal(report.results[0].failure_p95_ms, 5);
  assert.equal(report.steady_state.p95_ms, 200);
  assert.equal(report.steady_state.failure_p95_ms, 5);
});
