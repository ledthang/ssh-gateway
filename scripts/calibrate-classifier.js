'use strict';
const { DatabaseSync } = require('node:sqlite');
const { randomBytes } = require('node:crypto');
const { install } = require('../src/approval/provider');
const { evaluate } = require('../src/approval/calibration');

async function main() {
  const env = process.env;
  if (!env.CALIBRATION_ENDPOINT || !env.CALIBRATION_MODEL)
    throw Error('Set CALIBRATION_ENDPOINT and CALIBRATION_MODEL');
  const db = new DatabaseSync(':memory:');
  try {
    // Never open the deployed gateway database or persist provider credentials.
    const reviewer = install(db, { AI_REVIEW_SETTINGS_KEY: randomBytes(32).toString('base64') });
    reviewer.save({
      revision: 0,
      mode: 'custom',
      protocol: env.CALIBRATION_PROTOCOL || 'chat-completions',
      review_mode: 'shadow',
      endpoint: env.CALIBRATION_ENDPOINT,
      model: env.CALIBRATION_MODEL,
      destination_ip: env.CALIBRATION_DESTINATION_IP || null,
      timeout_ms: Number(env.CALIBRATION_TIMEOUT_MS || 2000),
      ...(env.CALIBRATION_KEY ? { secret: env.CALIBRATION_KEY } : {})
    });
    const report = await evaluate(reviewer, { samples: Number(env.CALIBRATION_SAMPLES || 10) });
    console.log(JSON.stringify(report, null, 2));
    if (report.safe_coverage !== 1 || report.valid_verdict_rate !== 1) process.exitCode = 1;
  } finally {
    db.close();
  }
}
if (require.main === module)
  main().catch(() => {
    console.error('Calibration failed. Check endpoint, model, pin, credentials, timeout and sample count.');
    process.exitCode = 1;
  });
