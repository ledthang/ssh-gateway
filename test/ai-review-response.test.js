'use strict';
const assert = require('node:assert/strict');
const test = require('node:test');
const { readReviewAllow } = require('../src/approval/response');

const safe = '{"classification":"safe","risk_score":10,"reason":"read_only"}';
const answer = (content = safe, message = {}, choice = {}) => ({
  choices: [{ finish_reason: 'stop', message: { role: 'assistant', content, ...message }, ...choice }]
});
const response = (body, options = {}) =>
  new Response(JSON.stringify(body), {
    headers: { 'Content-Type': 'application/json; charset=utf-8' },
    ...options
  });

test('accepts a complete assistant allow verdict with JSON whitespace', async () => {
  assert.equal(
    await readReviewAllow(response(answer(' { "classification": "safe", "risk_score": 20, "reason": "read_only" }\n'))),
    true
  );
});

test('leaves deferred, incomplete, and ambiguous verdicts for human review', async () => {
  const invalid = [
    answer('{"classification":"unknown","risk_score":100,"reason":"uncertain"}'),
    answer('{"classification":"safe","risk_score":21,"reason":"read_only"}'),
    answer('{"classification":"safe","risk_score":101,"reason":"read_only"}'),
    answer('{"classification":"safe","risk_score":-1,"reason":"read_only"}'),
    answer('{"classification":"safe","risk_score":0.5,"reason":"read_only"}'),
    answer('{"classification":"safe","risk_score":0,"reason":"sensitive"}'),
    answer('{"classification":"safe","risk_score":0,"risk_score":0,"reason":"read_only"}'),
    answer('{"classification":"safe","risk_score":0,"reason":"read_only","extra":true}'),
    answer('{"decision":"review"}'),
    answer('{"decision":"allow","note":"example"}'),
    answer('{"decision":"allow","decision":"allow"}'),
    answer('{"decision":"allow"} trailing text'),
    answer(safe, { role: 'user' }),
    answer(safe, { refusal: 'unavailable' }),
    answer(safe, { tool_calls: [] }),
    answer(safe, {}, { finish_reason: 'length' }),
    { choices: [...answer().choices, ...answer().choices] },
    { choices: [] },
    null
  ];
  for (const body of invalid) assert.equal(await readReviewAllow(response(body)), false);
});

test('requires successful JSON and bounds a streamed provider response', async () => {
  assert.equal(await readReviewAllow(response(answer(), { status: 503 })), false);
  assert.equal(await readReviewAllow(response(answer(), { headers: { 'Content-Type': 'text/plain' } })), false);
  const broken = new Response(Uint8Array.of(0xff), { headers: { 'Content-Type': 'application/json' } });
  assert.equal(await readReviewAllow(broken), false);
  let cancelled = false;
  const body = new ReadableStream({
    pull(controller) {
      controller.enqueue(new Uint8Array(8192).fill(32));
    },
    cancel() {
      cancelled = true;
    }
  });
  const oversized = new Response(body, { headers: { 'Content-Type': 'application/json' } });
  assert.equal(await readReviewAllow(oversized), false);
  assert.equal(cancelled, true);
});
