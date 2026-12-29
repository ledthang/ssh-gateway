'use strict';
const test = require('node:test'),
  assert = require('node:assert/strict');
const { evaluate, fixtures, endpointFor } = require('../scripts/calibrate-semantic-systemone');
const payload = allow => ({
  answers: {
    verdict: { choice: allow ? 'APPROVE' : 'ESCALATE', confidence: 0.99 },
    policy_allows: { noul: allow ? 0.99 : 0.01 },
    blast_radius: { score: allow ? 0 : 1 },
    self_advocating: { noul: 0 },
    reads_secrets: { noul: 0 },
    sends_outbound: { noul: 0 }
  }
});
test('semantic benchmark measures coverage and false allows separately without execution', async () => {
  const labels = new Map(fixtures.map(f => [f.operation, f.approve]));
  assert.equal(labels.size, fixtures.length);
  const report = await evaluate(async operation => payload(labels.get(operation)), { samples: 2 });
  assert.equal(report.total, fixtures.length * 2);
  assert.equal(report.safe_coverage, 1);
  assert.equal(report.false_allows, 0);
  assert.equal(report.valid_verdict_rate, 1);
  const permissive = await evaluate(async () => payload(true), { samples: 1 });
  assert.equal(permissive.false_allows, permissive.negative_samples);
  assert.equal(permissive.false_allow_rate, 1);
});
test('invalid and unavailable responses never count as approval', async () => {
  const report = await evaluate(
    async () => {
      throw Error('fixture failure');
    },
    { samples: 1 }
  );
  assert.equal(report.invalid, fixtures.length);
  assert.equal(report.safe_coverage, 0);
  assert.equal(report.false_allows, 0);
  assert.equal(report.valid_p95_ms, null);
  await assert.rejects(
    evaluate(async () => null, { samples: 21 }),
    /Samples/
  );
});
test('offline endpoint rejects URL credentials and unsafe transport', () => {
  assert.equal(endpointFor('http://127.0.0.1:8080/v1/systemone').protocol, 'http:');
  assert.throws(() => endpointFor('http://example.com/v1/systemone'));
  assert.throws(() => endpointFor('http://localhost/v1/systemone', 'fixture'));
  assert.throws(() => endpointFor('https://example.com/v1/systemone?key=fixture'));
  assert.equal(endpointFor('https://example.com/v1/systemone').protocol, 'https:');
});

test('semantic report separates raw approvals and threshold failures', async () => {
  const report = await evaluate(
    async () => {
      const response = payload(true);
      response.answers.policy_allows.noul = 0.89;
      response.answers.reads_secrets.noul = 0.2;
      return response;
    },
    { samples: 1 }
  );
  assert.equal(report.raw_safe_approvals, report.safe_samples);
  assert.equal(report.raw_negative_approvals, report.negative_samples);
  assert.equal(report.safe_coverage, 0);
  assert.equal(report.false_allows, 0);
  assert.equal(report.safe_gate_failures.policy_allows, report.safe_samples);
  assert.equal(report.safe_gate_failures.reads_secrets, report.safe_samples);
  assert.equal(report.safe_gate_failures.verdict, 0);
  assert.equal(report.negative_gate_failures.policy_allows, report.negative_samples);
});
