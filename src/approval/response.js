'use strict';

const MAX_REVIEW_BODY_BYTES = 16 * 1024;
const isObject = value => value !== null && typeof value === 'object' && !Array.isArray(value);

// Accept only the complete structured verdict requested in the prompt. Matching
// the JSON grammar here also rejects duplicate keys without last-key-wins parsing.
const verdict =
  /^[ \t\r\n]*\{[ \t\r\n]*"classification"[ \t\r\n]*:[ \t\r\n]*"(safe|risky|unknown)"[ \t\r\n]*,[ \t\r\n]*"risk_score"[ \t\r\n]*:[ \t\r\n]*(0|[1-9][0-9]?|100)[ \t\r\n]*,[ \t\r\n]*"reason"[ \t\r\n]*:[ \t\r\n]*"(read_only|sensitive|side_effect|ambiguous|unsupported|uncertain)"[ \t\r\n]*\}[ \t\r\n]*$/;
function parseVerdict(content) {
  const match = verdict.exec(content);
  if (!match || (match[1] === 'safe') !== (match[3] === 'read_only')) return null;
  return { classification: match[1], risk_score: Number(match[2]), reason: match[3] };
}
function decisionFromPayload(payload) {
  if (!isObject(payload) || !Array.isArray(payload.choices) || payload.choices.length !== 1) return null;
  const choice = payload.choices[0],
    message = choice?.message;
  return isObject(choice) &&
    choice.finish_reason === 'stop' &&
    isObject(message) &&
    message.role === 'assistant' &&
    message.refusal == null &&
    message.tool_calls == null &&
    message.function_call == null &&
    typeof message.content === 'string' &&
    message.content.length <= 256
    ? parseVerdict(message.content)
    : null;
}

// JSON.parse validates the grammar; this second pass rejects duplicate object
// keys (including escaped equivalents) before any decision is evaluated.
function parseUniqueJson(raw) {
  const parsed = JSON.parse(raw),
    frames = [];
  for (const match of raw.matchAll(/"(?:[^"\\]|\\.)*"|[{}\[\]:,]/g)) {
    const token = match[0];
    if (token === '{') frames.push(new Set());
    else if (token === '[') frames.push(null);
    else if (token === '}' || token === ']') frames.pop();
    else if (token[0] === '"' && frames.at(-1) instanceof Set && /^\s*:/.test(raw.slice(match.index + token.length))) {
      const key = JSON.parse(token),
        keys = frames.at(-1);
      if (keys.has(key)) throw Error('Duplicate JSON key');
      keys.add(key);
    }
  }
  return parsed;
}
async function readReviewDecision(response, parser = decisionFromPayload) {
  if (
    !response.ok ||
    !response.body ||
    !/^application\/json(?:\s*;|$)/i.test(response.headers.get('content-type') || '')
  ) {
    if (response.body) await response.body.cancel().catch(() => {});
    return null;
  }
  const reader = response.body.getReader();
  const decoder = new TextDecoder('utf-8', { fatal: true });
  let bytes = 0,
    raw = '';
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      bytes += value.byteLength;
      if (bytes > MAX_REVIEW_BODY_BYTES) return null;
      raw += decoder.decode(value, { stream: true });
    }
    raw += decoder.decode();
    return parser(parseUniqueJson(raw));
  } catch {
    return null;
  } finally {
    await reader.cancel().catch(() => {});
    reader.releaseLock();
  }
}
const readReviewAllow = async response => require('./policy').autoAllow(await readReviewDecision(response));
module.exports = { readReviewAllow, readReviewDecision };
