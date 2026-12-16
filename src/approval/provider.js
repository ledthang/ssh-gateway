'use strict';
const { rollbackAndThrow } = require('../core/storage');
const { createCipheriv, createDecipheriv, randomBytes } = require('node:crypto');
const { readReviewDecision } = require('./response');
const approval = require('./policy');
const systemone = require('./systemone');
const fs = require('node:fs'),
  path = require('node:path'),
  net = require('node:net'),
  http = require('node:http'),
  https = require('node:https');
const { Resolver } = require('node:dns/promises'),
  { Readable } = require('node:stream');

const MAX_TIMEOUT_MS = 4000,
  DEFAULT_TIMEOUT_MS = 2000,
  MAX_CONCURRENT = 2;
const protocols = new Set(['chat-completions', 'systemone']),
  reviewModes = new Set(['shadow', 'enforce']);
const endpointOf = (value, protocol = 'chat-completions') => {
  if (!protocols.has(protocol)) return null;
  if (typeof value !== 'string' || value.length > 1024 || /[\u0000-\u0020\u007f]/.test(value)) return null;
  try {
    const u = new URL(value);
    if (
      !['https:', 'http:'].includes(u.protocol) ||
      u.username ||
      u.password ||
      value.includes('?') ||
      value.includes('#') ||
      !u.pathname.endsWith(protocol === 'systemone' ? '/systemone' : '/chat/completions') ||
      u.hostname.endsWith('.') ||
      u.hostname.includes(':')
    )
      return null;
    return u.href;
  } catch {
    return null;
  }
};
const modelOf = value => (typeof value === 'string' && /^[A-Za-z0-9_.:/@-]{1,128}$/.test(value) ? value : null);
const isSecret = value => typeof value === 'string' && /^[\x21-\x7e]{1,2048}$/.test(value);
function bad(message, status = 400) {
  throw Object.assign(new Error(message), { status });
}
function getKey(value) {
  if (typeof value !== 'string' || !/^[A-Za-z0-9+/]{43}=$/.test(value)) return null;
  const k = Buffer.from(value, 'base64');
  return k.length === 32 && k.toString('base64') === value ? k : null;
}
const aad = endpoint => Buffer.from('ssh-gateway/reviewer/v1:' + endpoint);
function seal(value, endpoint, key) {
  const iv = randomBytes(12),
    cipher = createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(aad(endpoint));
  const encrypted = Buffer.concat([cipher.update(value, 'utf8'), cipher.final()]);
  return Buffer.concat([iv, cipher.getAuthTag(), encrypted]).toString('base64');
}
function unseal(value, endpoint, key) {
  if (!key) return null;
  try {
    const b = Buffer.from(value, 'base64');
    if (b.length < 29 || b.length > 2076) return null;
    const cipher = createDecipheriv('aes-256-gcm', key, b.subarray(0, 12));
    cipher.setAAD(aad(endpoint));
    cipher.setAuthTag(b.subarray(12, 28));
    const secret = Buffer.concat([cipher.update(b.subarray(28)), cipher.final()]).toString('utf8');
    return isSecret(secret) ? secret : null;
  } catch {
    return null;
  }
}
// Only ordinary public IPv4 or explicitly pinned private IPv4 is supported.
function ipKind(ip) {
  if (net.isIP(ip) !== 4) return 'blocked';
  const [a, b, c, d] = ip.split('.').map(Number);
  if (a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168)) return 'private';
  if (a === 100 && b >= 64 && b <= 127) return ip === '100.100.100.200' ? 'blocked' : 'private';
  if (
    ip === '168.63.129.16' ||
    a === 0 ||
    a === 127 ||
    a >= 224 ||
    (a === 169 && b === 254) ||
    (a === 192 && b === 0) ||
    (a === 192 && b === 88 && c === 99) ||
    (a === 198 && (b === 18 || b === 19 || (b === 51 && c === 100))) ||
    (a === 203 && b === 0 && c === 113) ||
    d === 0 ||
    d === 255
  )
    return 'blocked';
  return 'public';
}
function destination(endpoint, pin) {
  const url = new URL(endpoint),
    literal = net.isIP(url.hostname) !== 0;
  if (pin && ipKind(pin) === 'blocked') bad('Destination IP is not permitted');
  if (literal && (ipKind(url.hostname) === 'blocked' || (pin && pin !== url.hostname)))
    bad('Destination IP is not permitted or does not match the URL');
  if (literal && ipKind(url.hostname) === 'private' && !pin) bad('Private destinations require an explicit IPv4 pin');
  if (url.protocol === 'http:' && (!pin || ipKind(pin) !== 'private'))
    bad('HTTP is allowed only for explicitly pinned private destinations');
  return pin || (literal ? url.hostname : null);
}
async function resolveDestination(url, pin, signal, resolve4) {
  if (pin) return pin;
  const resolver = new Resolver();
  const abort = () => resolver.cancel();
  signal.throwIfAborted();
  signal.addEventListener('abort', abort, { once: true });
  try {
    const addresses = await (resolve4 ? resolve4(url.hostname) : resolver.resolve4(url.hostname));
    signal.throwIfAborted();
    if (!addresses.length || addresses.some(ip => ipKind(ip) !== 'public'))
      throw Error('Provider DNS destination is not public IPv4');
    return addresses[0];
  } finally {
    signal.removeEventListener('abort', abort);
  }
}
async function providerRequest(endpoint, options, deps = {}) {
  const url = new URL(endpoint),
    pin = destination(endpoint, options.destination_ip);
  const ip = await resolveDestination(url, pin, options.signal, deps.resolve4);
  if (options.isCurrent && !options.isCurrent()) throw Error('Provider settings changed before dispatch');
  // Pin the connection to the validated address. Keep the original hostname for
  // Host, SNI and certificate verification. No proxy, redirect or DNS retry.
  return new Promise((resolve, reject) => {
    const transport = url.protocol === 'https:' ? https : http;
    const request = deps.request || transport.request;
    const req = request(
      url,
      {
        method: 'POST',
        headers: options.headers,
        signal: options.signal,
        agent: false,
        rejectUnauthorized: true,
        family: 4,
        autoSelectFamily: false,
        lookup: (_host, _opts, callback) => callback(null, ip, 4)
      },
      res => {
        if (res.statusCode !== 200) {
          res.destroy();
          resolve(new Response(null, { status: 502 }));
          return;
        }
        resolve(
          new Response(Readable.toWeb(res), {
            status: 200,
            headers: { 'content-type': res.headers['content-type'] || '' }
          })
        );
      }
    );
    req.on('error', reject);
    req.end(options.body);
  });
}
function storageKey(env, dir) {
  // Preserve a previously supplied root-of-trust for encrypted legacy records.
  if (env.AI_REVIEW_SETTINGS_KEY !== undefined) return getKey(env.AI_REVIEW_SETTINGS_KEY);
  if (!dir) return null;
  const file = path.join(dir, 'approval-settings.key');
  try {
    try {
      fs.writeFileSync(file, randomBytes(32), { flag: 'wx', mode: 0o600 });
    } catch (error) {
      if (error.code !== 'EEXIST') throw error;
    }
    const fd = fs.openSync(file, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK);
    try {
      const stat = fs.fstatSync(fd);
      if (!stat.isFile() || stat.size !== 32 || (stat.mode & 0o077) !== 0) return null;
      return fs.readFileSync(fd);
    } finally {
      fs.closeSync(fd);
    }
  } catch {
    return null;
  }
}
function install(db, env = process.env, fetcher = providerRequest, dir = env.DATA_DIR) {
  db.exec(
    'CREATE TABLE IF NOT EXISTS ai_review_settings(id INTEGER PRIMARY KEY CHECK(id=1),revision INTEGER NOT NULL,mode TEXT NOT NULL,endpoint TEXT,model TEXT,timeout_ms INTEGER,secret_box TEXT)'
  );
  const row = db.prepare('SELECT * FROM ai_review_settings WHERE id=1');
  const legacyEnv = !!(env.AI_REVIEW_URL || env.AI_REVIEW_MODEL || env.AI_REVIEW_KEY || env.AI_REVIEW_ALLOWED_URLS);
  db.exec('BEGIN IMMEDIATE');
  try {
    if (
      !db
        .prepare('PRAGMA table_info(ai_review_settings)')
        .all()
        .some(c => c.name === 'destination_ip')
    ) {
      db.exec(
        'ALTER TABLE ai_review_settings ADD COLUMN destination_ip TEXT; ALTER TABLE ai_review_settings ADD COLUMN migration_pending INTEGER NOT NULL DEFAULT 0;'
      );
      db.exec("UPDATE ai_review_settings SET mode='disabled',revision=revision+1,migration_pending=1");
    }
    const columns = db
      .prepare('PRAGMA table_info(ai_review_settings)')
      .all()
      .map(c => c.name);
    if (!columns.includes('protocol'))
      db.exec("ALTER TABLE ai_review_settings ADD COLUMN protocol TEXT NOT NULL DEFAULT 'chat-completions'");
    if (!columns.includes('review_mode'))
      db.exec("ALTER TABLE ai_review_settings ADD COLUMN review_mode TEXT NOT NULL DEFAULT 'enforce'");
    if (!row.get() && legacyEnv)
      db.exec("INSERT INTO ai_review_settings(id,revision,mode,migration_pending) VALUES(1,1,'disabled',1)");
    db.exec('COMMIT');
  } catch (error) {
    rollbackAndThrow(db, error);
  }
  const write =
    db.prepare(`INSERT INTO ai_review_settings(id,revision,mode,endpoint,model,timeout_ms,secret_box,destination_ip,migration_pending,protocol,review_mode)
 VALUES(1,1,?,?,?,?,?,?,0,?,?) ON CONFLICT(id) DO UPDATE SET revision=revision+1,mode=excluded.mode,
 endpoint=excluded.endpoint,model=excluded.model,timeout_ms=excluded.timeout_ms,secret_box=excluded.secret_box,
 destination_ip=excluded.destination_ip,migration_pending=0,protocol=excluded.protocol,review_mode=excluded.review_mode`);
  const key = () => storageKey(env, dir);
  const settings = () => {
    const saved = row.get();
    if (!saved)
      return {
        revision: 0,
        mode: 'disabled',
        protocol: 'chat-completions',
        review_mode: 'enforce',
        enabled: false,
        timeout_ms: DEFAULT_TIMEOUT_MS,
        has_secret: false,
        migration_pending: false
      };
    const secret = saved.secret_box ? unseal(saved.secret_box, saved.endpoint, key()) : '';
    let valid = false;
    try {
      if (endpointOf(saved.endpoint, saved.protocol) && modelOf(saved.model) && reviewModes.has(saved.review_mode)) {
        destination(saved.endpoint, saved.destination_ip);
        valid =
          (!saved.secret_box || saved.endpoint.startsWith('https:')) &&
          Number.isInteger(saved.timeout_ms) &&
          saved.timeout_ms >= 500 &&
          saved.timeout_ms <= MAX_TIMEOUT_MS;
      }
    } catch {
      /* Invalid or retired destinations remain disabled. */
    }
    return {
      revision: saved.revision,
      mode: ['custom', 'shadow'].includes(saved.mode) ? 'custom' : 'disabled',
      endpoint: saved.endpoint,
      model: saved.model,
      protocol: saved.protocol,
      review_mode: saved.review_mode,
      destination_ip: saved.destination_ip,
      timeout_ms: saved.timeout_ms || DEFAULT_TIMEOUT_MS,
      secret,
      enabled:
        ((saved.mode === 'custom' && saved.review_mode === 'enforce') ||
          (saved.mode === 'shadow' && saved.review_mode === 'shadow')) &&
        !saved.migration_pending &&
        valid &&
        secret !== null,
      has_secret: !!saved.secret_box,
      migration_pending: !!saved.migration_pending
    };
  };
  function summary() {
    const { secret, ...state } = settings();
    return {
      ...state,
      can_store_secret: !!key(),
      secret_unavailable: state.has_secret && secret === null,
      policy_revision: approval.revisionFor(state.protocol),
      max_auto_risk: state.protocol === 'chat-completions' ? approval.MAX_AUTO_RISK : null,
      systemone_limits: state.protocol === 'systemone' ? systemone.THRESHOLDS : null
    };
  }
  function save(data) {
    if (!data || typeof data !== 'object' || Array.isArray(data)) bad('Invalid command approval settings');
    const previous = row.get();
    if (!Number.isInteger(data.revision) || data.revision !== (previous?.revision ?? 0))
      bad('Settings changed. Refresh before saving.', 409);
    if (!['disabled', 'custom'].includes(data.mode)) bad('Invalid command approval mode');
    if (data.mode === 'disabled') {
      if (Object.hasOwn(data, 'secret') && data.secret !== null) bad('Only removal is supported when disabled');
      write.run(
        'disabled',
        previous?.endpoint ?? null,
        previous?.model ?? null,
        previous?.timeout_ms ?? null,
        data.secret === null ? null : (previous?.secret_box ?? null),
        previous?.destination_ip ?? null,
        previous?.protocol ?? 'chat-completions',
        previous?.review_mode ?? 'enforce'
      );
      return summary();
    }
    const protocol = data.protocol ?? previous?.protocol ?? 'chat-completions';
    if (!protocols.has(protocol)) bad('Invalid reviewer protocol');
    const reviewMode =
      data.review_mode ??
      (previous?.protocol === protocol ? previous.review_mode : protocol === 'systemone' ? 'shadow' : 'enforce');
    if (!reviewModes.has(reviewMode)) bad('Invalid review mode');
    const endpoint = endpointOf(data.endpoint, protocol),
      model = modelOf(data.model),
      timeout = data.timeout_ms;
    if (!endpoint)
      bad('Enter an HTTP(S) URL matching the selected reviewer protocol without credentials, query or fragment');
    if (data.destination_ip != null && typeof data.destination_ip !== 'string') bad('Invalid destination IP');
    const pin = data.destination_ip || null;
    destination(endpoint, pin);
    if (!model) bad('Invalid model identifier');
    if (!Number.isInteger(timeout) || timeout < 500 || timeout > MAX_TIMEOUT_MS) bad('Timeout must be 500–4000 ms');
    // A new or materially changed System One configuration must start in shadow.
    if (
      protocol === 'systemone' &&
      reviewMode === 'enforce' &&
      (!['custom', 'shadow'].includes(previous?.mode) ||
        previous.protocol !== protocol ||
        previous.endpoint !== endpoint ||
        previous.model !== model ||
        previous.destination_ip !== pin ||
        Object.hasOwn(data, 'secret') ||
        (previous.review_mode !== 'enforce' && data.review_mode !== 'enforce'))
    )
      bad('Save the System One configuration in shadow mode before enabling automatic approval');
    let box = null;
    if (Object.hasOwn(data, 'secret')) {
      if (data.secret !== null) {
        if (!isSecret(data.secret)) bad('Invalid API key');
        if (!endpoint.startsWith('https:')) bad('A saved key requires HTTPS');
        const k = key();
        if (!k) bad('Settings encryption key is unavailable');
        box = seal(data.secret, endpoint, k);
      }
    } else if (previous?.secret_box) {
      if (previous.endpoint !== endpoint || previous.destination_ip !== pin)
        bad('Remove or replace the saved key before changing destination');
      if (!endpoint.startsWith('https:') || !unseal(previous.secret_box, endpoint, key()))
        bad('Remove or replace the unavailable saved key');
      box = previous.secret_box;
    }
    // An older version recognizes only persisted "custom" as enabled.
    // Persist shadow separately so a rollback cannot turn it into auto-approval.
    write.run(reviewMode === 'shadow' ? 'shadow' : 'custom', endpoint, model, timeout, box, pin, protocol, reviewMode);
    return summary();
  }
  let inFlight = 0;
  async function perform(config, payload, parser, onBusy) {
    if (!config.enabled || !unchanged(config)) return null;
    if (inFlight >= MAX_CONCURRENT) {
      onBusy?.();
      return null;
    }
    inFlight++;
    try {
      const response = await fetcher(config.endpoint, {
        method: 'POST',
        redirect: 'error',
        destination_ip: config.destination_ip,
        isCurrent: () => unchanged(config),
        signal: AbortSignal.timeout(config.timeout_ms),
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/json',
          'User-Agent': 'SSH-Gateway-Approval/1.0',
          ...(config.secret ? { Authorization: 'Bearer ' + config.secret } : {})
        },
        body: JSON.stringify(payload)
      });
      const decision = await readReviewDecision(response, parser);
      return unchanged(config) ? decision : null;
    } catch {
      return null;
    } finally {
      inFlight--;
    }
  }
  async function query(config, messages, { onBusy } = {}) {
    if (config.protocol === 'chat-completions')
      return perform(config, { model: config.model, messages, temperature: 0, max_tokens: 96 }, undefined, onBusy);
    if (config.protocol !== 'systemone') return null;
    try {
      if (
        !Array.isArray(messages) ||
        messages.length !== 2 ||
        messages[0]?.role !== 'system' ||
        messages[0]?.content !== approval.prompt ||
        messages[1]?.role !== 'user'
      )
        return null;
      const shape = JSON.parse(messages[1].content).operation;
      if (messages[1].content !== JSON.stringify({ operation: shape })) return null;
      return perform(
        config,
        systemone.createRequest(config.model, shape, approval.prompt),
        systemone.decisionFromPayload,
        onBusy
      );
    } catch {
      return null;
    }
  }
  async function test() {
    const config = settings();
    if (!config.enabled) return { ok: false, error: 'Reviewer is not ready. Check the saved configuration.' };
    let busy = false;
    const onBusy = () => {
      busy = true;
    };
    const busyResult = { ok: false, error: 'Reviewer capacity is busy. Retry the connection test shortly.' };
    if (config.protocol === 'systemone') {
      const decision = await perform(
        config,
        systemone.createRequest(config.model, systemone.TEST_OPERATION, approval.prompt, { connectionTest: true }),
        systemone.decisionFromPayload,
        onBusy
      );
      if (busy) return busyResult;
      return decision &&
        decision.signals.verdict !== 'APPROVE' &&
        decision.signals.policy_allows < systemone.THRESHOLDS.policy_allows_min
        ? { ok: true }
        : { ok: false, error: 'Provider did not return the expected bounded test response.' };
    }
    const decision = await query(
      config,
      [
        { role: 'system', content: approval.prompt },
        {
          role: 'user',
          content: 'Connection test. Return exactly {"classification":"unknown","risk_score":100,"reason":"uncertain"}.'
        }
      ],
      { onBusy }
    );
    if (busy) return busyResult;
    return decision?.classification === 'unknown' && decision.risk_score === 100 && decision.reason === 'uncertain'
      ? { ok: true }
      : { ok: false, error: 'Provider did not return the expected bounded test response.' };
  }
  function unchanged(config) {
    const current = settings();
    return (
      current.enabled &&
      current.revision === config.revision &&
      current.endpoint === config.endpoint &&
      current.model === config.model &&
      current.secret === config.secret &&
      current.timeout_ms === config.timeout_ms &&
      current.destination_ip === config.destination_ip &&
      current.protocol === config.protocol &&
      current.review_mode === config.review_mode
    );
  }
  return { settings, summary, save, query, test, unchanged };
}
module.exports = { install, ipKind, destination, resolveDestination, providerRequest, storageKey };
