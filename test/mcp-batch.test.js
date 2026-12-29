'use strict';
const test = require('node:test'),
  assert = require('node:assert/strict');
const { createMcp } = require('../src/http/mcp');
const { err, num } = require('../src/core/validation');

function fixture(outcomes, mode = 'temporary') {
  const calls = [];
  let faults = 0;
  const { tool } = createMcp({
    err,
    num,
    allowed: () => ({ mode }),
    retention: {
      fault() {
        faults++;
      }
    },
    request(agent, identity, command) {
      calls.push({ agent, identity, command });
      const outcome = outcomes[calls.length - 1];
      if (outcome instanceof Error) throw outcome;
      assert.ok(outcome, 'unexpected dispatch');
      return outcome;
    }
  });
  const submit = commands => tool({ id: 1 }, 'execute_batch', { identity_id: 2, commands });
  return { submit, calls, faults: () => faults };
}
const receipt = (job_id, status = 'pending_approval') => ({ job_id, status });
const rejection = (status, message) => Object.assign(Error(message), { status });

test('batch success keeps existing job receipts and records original item positions', () => {
  const first = receipt('fixture-a'),
    second = receipt('fixture-b', 'queued');
  const f = fixture([first, second]);
  assert.deepEqual(f.submit(['fixture A', 'fixture B']), [
    { ...first, index: 0, admission: 'admitted' },
    { ...second, index: 1, admission: 'admitted' }
  ]);
  assert.deepEqual(
    f.calls.map(x => x.command),
    ['fixture A', 'fixture B']
  );
  assert.equal(f.faults(), 0);
});
test('mixed admission and capacity failures retain receipts and never submit the remainder', () => {
  for (const status of [400, 429]) {
    const first = receipt('fixture-a'),
      reason = 'Fixture rejection';
    const f = fixture([first, rejection(status, reason)]);
    assert.deepEqual(f.submit(['fixture A', 'fixture B', 'fixture C']), [
      { ...first, index: 0, admission: 'admitted' },
      { index: 1, admission: 'rejected', error: reason },
      { index: 2, admission: 'not_attempted' }
    ]);
    assert.equal(f.calls.length, 2);
    // Only the unattempted item can be submitted without duplicating an admitted one.
    const retry = fixture([receipt('fixture-c')]);
    assert.equal(retry.submit(['fixture C'])[0].admission, 'admitted');
    assert.deepEqual(
      retry.calls.map(x => x.command),
      ['fixture C']
    );
  }
});
test('first-item rejection reports zero admissions; invalid envelopes dispatch nothing', () => {
  const f = fixture([rejection(400, 'Fixture validation failure')]);
  assert.deepEqual(f.submit(['fixture A', 'fixture B']), [
    { index: 0, admission: 'rejected', error: 'Fixture validation failure' },
    { index: 1, admission: 'not_attempted' }
  ]);
  const invalid = fixture([]);
  for (const commands of [[], null, Array(11).fill('fixture')])
    assert.throws(() => invalid.submit(commands), /Batch size/);
  assert.equal(invalid.calls.length, 0);
  const standing = fixture([], 'standing');
  assert.throws(() => standing.submit(['fixture A', 'fixture B']), /one command/);
  assert.equal(standing.calls.length, 0);
});
test('unexpected storage failure is ambiguous, does not leak details, and still records a fault', () => {
  const first = receipt('fixture-a'),
    failure = Object.assign(Error('fixture internal diagnostic'), { errcode: 13 });
  const f = fixture([first, failure]);
  assert.deepEqual(f.submit(['fixture A', 'fixture B', 'fixture C']), [
    { ...first, index: 0, admission: 'admitted' },
    { index: 1, admission: 'unknown', error: 'Tool execution failed' },
    { index: 2, admission: 'not_attempted' }
  ]);
  assert.equal(f.calls.length, 2);
  assert.equal(f.faults(), 1);
});
