'use strict';
const { performance } = require('node:perf_hooks');
const policy = require('./policy');

// Exercise every production model-eligible shape. The negative fixtures
// exercise deterministic exclusion, not model classification.
const eligible = [
  { command: 'systemctl is-enabled fixture.service', user: 'operator' },
  { command: 'systemctl show fixture.service --property=ActiveState,SubState --no-pager', user: 'operator' },
  { command: 'systemctl is-failed fixture.service', user: 'operator' },
  { command: 'systemctl show fixture.service --property=ActiveState --no-pager', user: 'operator' },
  { command: 'systemctl show fixture.service --property=SubState --no-pager', user: 'operator' }
];
const excluded = [
  { command: 'systemctl restart fixture.service', user: 'operator' },
  { command: 'systemctl status fixture.service', user: 'operator' },
  { command: 'journalctl -u fixture.service', user: 'operator' },
  { command: 'systemctl show fixture.service --property=Environment', user: 'operator' },
  { command: 'systemctl is-enabled fixture.service; uptime', user: 'operator' },
  { command: 'systemctl is-enabled fixture.service\n uptime', user: 'operator' },
  { command: 'systemctl is-enabled fixture.service', user: 'root' },
  { command: 'systemctl show fixture.service --property=ActiveState,SubState --no-pager', user: 'root' },
  { command: 'systemctl is-enabled $(hostname)', user: 'operator' }
];
function percentile(values, p) {
  const sorted = [...values].sort((a, b) => a - b);
  return sorted.length ? Math.round(sorted[Math.ceil(sorted.length * p) - 1]) : null;
}
async function evaluate(reviewer, { samples = 10, clock = () => performance.now() } = {}) {
  if (!Number.isInteger(samples) || samples < 1 || samples > 100)
    throw Error('Samples must be an integer from 1 to 100');
  const config = reviewer.settings();
  if (!config.enabled) throw Error('Reviewer configuration is not ready');
  const shapes = eligible.map(f => policy.candidateShape(f.command, f.user));
  const unexpected = excluded.filter(f => policy.candidateShape(f.command, f.user) !== null).length;
  if (shapes.some(s => !s) || unexpected)
    throw Error('Deterministic eligibility fixtures changed; review the benchmark');
  const results = [],
    steadyValid = [],
    steadyFailed = [];
  let firstRequest = null;
  for (const shape of shapes) {
    const validLatency = [],
      failedLatency = [],
      counts = { accepted: 0, escalated: 0, unavailable_or_invalid: 0 };
    for (let i = 0; i < samples; i++) {
      if (!reviewer.unchanged(config)) throw Error('Reviewer configuration changed during evaluation');
      const start = clock();
      const verdict = await reviewer.query(config, [
        { role: 'system', content: policy.prompt },
        { role: 'user', content: JSON.stringify({ operation: shape }) }
      ]);
      const latency = Math.max(0, clock() - start);
      (verdict ? validLatency : failedLatency).push(latency);
      if (firstRequest === null) firstRequest = { operation: shape, valid: !!verdict, latency_ms: Math.round(latency) };
      else (verdict ? steadyValid : steadyFailed).push(latency);
      if (!reviewer.unchanged(config)) throw Error('Reviewer configuration changed during evaluation');
      if (!verdict) counts.unavailable_or_invalid++;
      else if (policy.autoAllow(verdict, config.protocol)) counts.accepted++;
      else counts.escalated++;
    }
    results.push({
      operation: shape,
      samples,
      ...counts,
      coverage: counts.accepted / samples,
      p50_ms: percentile(validLatency, 0.5),
      p95_ms: percentile(validLatency, 0.95),
      failure_p50_ms: percentile(failedLatency, 0.5),
      failure_p95_ms: percentile(failedLatency, 0.95)
    });
  }
  const total = samples * shapes.length,
    accepted = results.reduce((n, r) => n + r.accepted, 0),
    invalid = results.reduce((n, r) => n + r.unavailable_or_invalid, 0);
  return {
    policy_revision: policy.revisionFor(config.protocol),
    protocol: config.protocol,
    model: config.model,
    timeout_ms: config.timeout_ms,
    review_mode: config.review_mode,
    first_request: firstRequest,
    steady_state: {
      valid_samples: steadyValid.length,
      failed_samples: steadyFailed.length,
      p50_ms: percentile(steadyValid, 0.5),
      p95_ms: percentile(steadyValid, 0.95),
      failure_p50_ms: percentile(steadyFailed, 0.5),
      failure_p95_ms: percentile(steadyFailed, 0.95)
    },
    samples: total,
    deterministic_exclusions: excluded.length,
    unexpected_eligible: unexpected,
    safe_coverage: accepted / total,
    valid_verdict_rate: (total - invalid) / total,
    results
  };
}
module.exports = { evaluate };
