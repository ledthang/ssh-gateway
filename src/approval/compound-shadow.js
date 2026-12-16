'use strict';
const { performance } = require('node:perf_hooks');
const { analyze } = require('./analyzer');
const policy = require('./policy');
const revision = 'and-v1-' + policy.revisionFor('systemone');

// Telemetry only. Never emit a job decision, executable text or provider payload.
async function measure(command, shell, query, current) {
  const start = performance.now();
  let calls = 0;
  const result = reason => ({
    revision,
    reason,
    calls,
    matched: reason === 'matched',
    latency_ms: Math.round(performance.now() - start)
  });
  const tree = analyze(command, shell);
  if (tree.kind !== 'and') return result('unsupported');
  const shapes = new Set(tree.operations.filter(op => op.kind === 'semantic').map(op => op.shape));
  for (const shape of shapes) {
    if (!current()) return result('stale');
    if (performance.now() - start >= 5000) return result('timeout');
    let busy = false,
      verdict;
    calls++;
    try {
      verdict = await query(shape, () => {
        busy = true;
      });
    } catch {
      return result('unavailable');
    }
    if (busy) {
      calls--;
      return result('busy');
    }
    if (performance.now() - start >= 5000) return result('timeout');
    if (!verdict) return result('unavailable');
    if (verdict.classification !== 'safe' || verdict.reason !== 'read_only' || !policy.autoAllow(verdict, 'systemone'))
      return result('referred');
  }
  return result(current() ? 'matched' : 'stale');
}

module.exports = { measure };
