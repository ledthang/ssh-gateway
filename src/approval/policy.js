'use strict';
const fs = require('node:fs'),
  path = require('node:path'),
  crypto = require('node:crypto');
const prompt = fs.readFileSync(path.join(__dirname, '../../COMMAND_APPROVAL.md'), 'utf8');
const version = 'v1',
  revision = version + '-' + crypto.createHash('sha256').update(prompt).digest('hex').slice(0, 12);
const MAX_AUTO_RISK = 20;
const systemone = require('./systemone');
const systemoneRevision =
  'systemone-v1-' +
  crypto
    .createHash('sha256')
    .update(JSON.stringify([systemone.questionsFor(prompt), systemone.THRESHOLDS, systemone.SHAPES]))
    .digest('hex')
    .slice(0, 12);
function revisionFor(protocol = 'chat-completions') {
  return protocol === 'systemone' ? systemoneRevision : protocol === 'chat-completions' ? revision : null;
}
function candidateShape(command, user) {
  if (user === 'root' || typeof command !== 'string') return null;
  // No arbitrary identifiers or raw command text are sent to the provider.
  const unit = '[A-Za-z0-9][A-Za-z0-9_.@-]{0,63}';
  if (new RegExp('^systemctl is-enabled ' + unit + '$').test(command) && !/[\r\n]/.test(command))
    return 'systemctl is-enabled UNIT';
  if (/[\r\n]/.test(command)) return null;
  if (new RegExp('^systemctl is-failed ' + unit + '$').test(command)) return 'systemctl is-failed UNIT';
  const show = new RegExp(
    '^systemctl show ' + unit + ' --property=(ActiveState,SubState|ActiveState|SubState) --no-pager$'
  ).exec(command);
  if (show) return 'systemctl show UNIT --property=' + show[1] + ' --no-pager';
  return null;
}
function autoAllow(verdict, protocol = 'chat-completions') {
  if (protocol === 'systemone') return verdict?.protocol === 'systemone' && systemone.allPass(verdict.signals);
  if (protocol !== 'chat-completions') return false;
  return (
    verdict?.classification === 'safe' &&
    verdict.reason === 'read_only' &&
    Number.isInteger(verdict.risk_score) &&
    verdict.risk_score >= 0 &&
    verdict.risk_score <= MAX_AUTO_RISK
  );
}
module.exports = { prompt, version, revision, revisionFor, MAX_AUTO_RISK, candidateShape, autoAllow };
