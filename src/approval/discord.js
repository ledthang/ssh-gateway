'use strict';
const crypto = require('node:crypto');
const WebSocket = require('ws');
const { storageKey } = require('./provider');
const snow = v => typeof v === 'string' && /^[0-9]{17,20}$/.test(v);
const tokenOk = v => typeof v === 'string' && /^[A-Za-z0-9_.-]{30,200}$/.test(v);
const interactionTokenOk = v => typeof v === 'string' && /^[A-Za-z0-9_.-]{20,512}$/.test(v);
const bad = (message, status = 400) => {
  throw Object.assign(Error(message), { status });
};
const DELIVERY_LIMIT = 500,
  UNCERTAIN_AGE_MS = 60 * 60 * 1000;
// A rejected HTTP message request is different from a lost receipt or a
// server-side error. Never infer that an ambiguous request was not delivered.
const definiteMessageFailure = error =>
  [400, 401, 403, 404, 405, 413, 415, 422, 429].includes(error?.discordHttpStatus);
function retryDelay(value) {
  const seconds = Number(value);
  return Number.isFinite(seconds) && seconds > 0 ? Math.max(3000, Math.ceil(seconds * 1000)) : 60000;
}
const fixed = new Set(['uptime', 'free -h', 'df -h', 'hostname', 'id', 'date']);
const allowedCommand = cmd =>
  typeof cmd === 'string' &&
  !/[\r\n]/.test(cmd) &&
  (fixed.has(cmd) ||
    /^systemctl (?:is-active|is-enabled|restart|start|stop) [A-Za-z0-9][A-Za-z0-9_.@-]{0,63}$/.test(cmd) ||
    /^systemctl show [A-Za-z0-9][A-Za-z0-9_.@-]{0,63} --property=ActiveState,SubState --no-pager$/.test(cmd));
// Broad disclosure is opt-in; ambiguous text and recognizable credential markers
// remain WebUI-only. This is not a general-purpose secret detector.
const exactText = (value, max = 1000) =>
  typeof value === 'string' &&
  value.length > 0 &&
  value.length <= max &&
  /^[\x20-\x7e]+$/.test(value) &&
  !value.includes(String.fromCharCode(96)) &&
  value.trim() === value;
const broadCommand = cmd =>
  exactText(cmd) &&
  !/(?:password|passwd|secret|token|credential|authorization|api[_-]?key|private[_-]?key|bearer|BEGIN [A-Z ]*PRIVATE KEY|https?:\/\/[^/\s]*@)/i.test(
    cmd
  );
function canDiscloseCommand(cmd, c) {
  const mode = c.command_mode ?? 'selected';
  return mode === 'all' ? broadCommand(cmd) : mode === 'selected' && c.disclose.includes(cmd) && allowedCommand(cmd);
}
const linkOf = value => {
  if (!value) return '';
  try {
    const u = new URL(value);
    return u.protocol === 'https:' && !u.username && !u.password && !u.search && !u.hash && u.pathname === '/'
      ? u.origin
      : null;
  } catch {
    return null;
  }
};
const safeLabel = v =>
  String(v ?? '')
    .replace(/[^A-Za-z0-9_.@:/ -]/g, '?')
    .slice(0, 100);
function seal(token, key) {
  const iv = crypto.randomBytes(12),
    cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(Buffer.from('ssh-gateway/discord/v1'));
  return Buffer.concat([iv, cipher.update(token, 'utf8'), cipher.final(), cipher.getAuthTag()]).toString('base64');
}
function unseal(box, key) {
  if (!box || !key) return null;
  try {
    const b = Buffer.from(box, 'base64');
    if (b.length < 58 || b.length > 228) return null;
    const cipher = crypto.createDecipheriv('aes-256-gcm', key, b.subarray(0, 12));
    cipher.setAAD(Buffer.from('ssh-gateway/discord/v1'));
    cipher.setAuthTag(b.subarray(-16));
    const token = Buffer.concat([cipher.update(b.subarray(12, -16)), cipher.final()]).toString('utf8');
    return tokenOk(token) ? token : null;
  } catch {
    return null;
  }
}
async function rest(token, method, route, body) {
  // All paths are constructed exclusively from validated snowflakes and fixed API routes.
  const response = await fetch('https://discord.com/api/v10' + route, {
    method,
    redirect: 'error',
    signal: AbortSignal.timeout(2500),
    headers: { ...(token ? { Authorization: 'Bot ' + token } : {}), 'Content-Type': 'application/json' },
    ...(body ? { body: JSON.stringify(body) } : {})
  });
  if (!response.ok) {
    const error = Object.assign(Error('Discord request failed (' + response.status + ')'), {
      discordHttpStatus: response.status
    });
    if (response.status === 429) error.retryAfter = response.headers.get('retry-after');
    await response.body?.cancel().catch(() => {});
    throw error;
  }
  if (response.status === 204 || !response.body) return null;
  const reader = response.body.getReader();
  let bytes = 0;
  const chunks = [];
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      bytes += value.length;
      if (bytes > 65536) throw Error('Discord response too large');
      chunks.push(Buffer.from(value));
    }
    return JSON.parse(Buffer.concat(chunks).toString('utf8'));
  } finally {
    await reader.cancel().catch(() => {});
    reader.releaseLock();
  }
}
function privateChannel(channel, c) {
  return (
    channel?.id === c.channel_id &&
    channel.guild_id === c.guild_id &&
    channel.type === 0 &&
    Array.isArray(channel.permission_overwrites) &&
    channel.permission_overwrites.some(o => {
      try {
        return (
          o.id === c.guild_id && o.type === 0 && (BigInt(o.deny) & 1024n) !== 0n && (BigInt(o.allow) & 1024n) === 0n
        );
      } catch {
        return false;
      }
    })
  );
}
function privateDM(channel, recipient, id = channel?.id) {
  return (
    snow(id) &&
    channel?.id === id &&
    channel.type === 1 &&
    channel.guild_id == null &&
    Array.isArray(channel.recipients) &&
    channel.recipients.length === 1 &&
    channel.recipients[0]?.id === recipient &&
    channel.recipients[0]?.bot !== true
  );
}
function notification(job, c) {
  const lease = job.kind === 'lease';
  const webButton = c.web_url ? [{ type: 2, style: 5, label: 'Open WebUI', url: c.web_url + '/' }] : [];
  const payload = (title, description, buttons, requestId) => ({
    content: '',
    allowed_mentions: { parse: [] },
    embeds: [
      { title, description, color: 0xe0a526, ...(requestId ? { footer: { text: 'Request: ' + requestId } } : {}) }
    ],
    components: buttons.length ? [{ type: 1, components: buttons }] : []
  });
  const reminder = () => ({
    exact: false,
    payload: payload(
      lease ? 'Temporary access requested' : 'Command approval required',
      'Review in the authenticated WebUI owner inbox.',
      c.web_url ? [{ type: 2, style: 5, label: 'Open owner inbox', url: c.web_url + '/' }] : []
    )
  });
  if (job.web_only) return reminder();
  const expires = '**Expires:** <t:' + Math.floor(job.expires / 1000) + ':R>';
  const identity =
    job.requester && job.key ? '**Requester:** `' + job.requester + '` · **Key:** `' + job.key + '`' : null;
  if (lease) {
    if (c.lease_approvals !== true || c.disclose_destination !== true) return reminder();
    const description = [
      '**Target:** `' + job.target + '`',
      identity,
      '**Duration:** ' + job.minutes + ' minutes · **Purpose:** ' + job.purpose,
      expires
    ]
      .filter(Boolean)
      .join('\n');
    return {
      exact: true,
      payload: payload(
        'Temporary access requested',
        description,
        [
          { type: 2, style: 3, label: 'Grant ' + job.minutes + ' minutes', custom_id: 'sg:a:' + job.id },
          { type: 2, style: 4, label: 'Deny', custom_id: 'sg:d:' + job.id },
          ...webButton
        ],
        job.id.slice(6)
      )
    };
  }
  const commandVisible = canDiscloseCommand(job.command, c),
    destinationVisible = c.disclose_destination === true;
  const exact = commandVisible && destinationVisible;
  if (!commandVisible) return reminder();
  const description = [
    '```bash\n' + job.command + '\n```',
    ...(exact ? ['**Target:** `' + safeLabel(job.target) + '`', identity] : ['Review in WebUI.']),
    expires
  ]
    .filter(Boolean)
    .join('\n');
  const buttons = exact
    ? [
        { type: 2, style: 3, label: 'Approve once', custom_id: 'sg:a:' + job.id },
        { type: 2, style: 4, label: 'Deny', custom_id: 'sg:d:' + job.id }
      ]
    : [];
  return { exact, payload: payload('Command approval required', description, [...buttons, ...webButton], job.id) };
}
function install({
  db,
  dir,
  env = process.env,
  adminId,
  audit,
  linkedActor = () => true,
  inspect,
  decide,
  ownerScoped = false,
  pendingJobs,
  transport = rest,
  connect = url => new WebSocket(url, { maxPayload: 1024 * 1024, followRedirects: false, handshakeTimeout: 5000 }),
  autoStart = true,
  clock = Date.now
}) {
  db.exec(
    'CREATE TABLE IF NOT EXISTS discord_settings(id INTEGER PRIMARY KEY CHECK(id=1),revision INTEGER NOT NULL,enabled INTEGER NOT NULL,config TEXT NOT NULL,secret_box TEXT); CREATE TABLE IF NOT EXISTS discord_deliveries(job_id TEXT PRIMARY KEY,revision INTEGER NOT NULL,binding TEXT NOT NULL,exact INTEGER NOT NULL,channel_id TEXT NOT NULL,message_id TEXT,finished INTEGER NOT NULL DEFAULT 0)'
  );
  // Existing reservations have no timestamp. Start their bounded aging window
  // at migration; never resend them just because the process restarted.
  const columns = new Set(
    db
      .prepare('PRAGMA table_info(discord_deliveries)')
      .all()
      .map(row => row.name)
  );
  if (!columns.has('reserved_at'))
    db.exec('ALTER TABLE discord_deliveries ADD COLUMN reserved_at INTEGER NOT NULL DEFAULT 0');
  if (!columns.has('outcome')) db.exec('ALTER TABLE discord_deliveries ADD COLUMN outcome TEXT');
  db.prepare('UPDATE discord_deliveries SET reserved_at=? WHERE reserved_at=0').run(clock());
  db.exec(
    'CREATE TABLE IF NOT EXISTS discord_owner_links(user_id INTEGER PRIMARY KEY,discord_id TEXT NOT NULL,bot_id TEXT NOT NULL)'
  );
  const get = db.prepare('SELECT * FROM discord_settings WHERE id=1');
  const links = db.prepare('SELECT * FROM discord_owner_links WHERE user_id=?');
  const pairings = new Map();
  const empty = { guild_id: '', channel_id: '', web_url: '', approvers: [], disclose: [], disclose_destination: false };
  // Old actionable messages must not survive the new disclosure policy.
  const prior = get.get();
  if (prior && !Object.hasOwn(JSON.parse(prior.config), 'disclose_destination')) {
    const config = { ...JSON.parse(prior.config), disclose: [], disclose_destination: false };
    db.prepare('UPDATE discord_settings SET revision=revision+1,config=? WHERE id=1').run(JSON.stringify(config));
  }
  if (ownerScoped && prior && !JSON.parse(prior.config).owner_scoped_notices) {
    const current = get.get(),
      config = { ...JSON.parse(current.config), owner_scoped_notices: true };
    db.prepare('UPDATE discord_settings SET enabled=0,revision=revision+1,config=? WHERE id=1').run(
      JSON.stringify(config)
    );
  }
  const key = () => storageKey(env, dir);
  let socket = null,
    heartbeat = null,
    handshake = null,
    reconnectAt = 0,
    ready = false,
    botId = null,
    busy = false,
    closed = false,
    generation = 0,
    connectRevision = null,
    seq = null,
    ack = true,
    status = 'Disabled';
  const interactions = new Set(),
    sessionDecisions = new Map();
  let cleanupOffset = 0,
    notificationRetryAt = 0,
    pendingRevision = null,
    pendingBatch = [];
  function cleanupBatch(c) {
    const rows = db
      .prepare('SELECT * FROM discord_deliveries WHERE message_id IS NOT NULL AND finished=0 ORDER BY revision,job_id')
      .all()
      .filter(row => retirementNeeded(c, row));
    if (!rows.length) return [];
    const start = cleanupOffset % rows.length;
    cleanupOffset = (start + 3) % rows.length;
    return rows.slice(start).concat(rows.slice(0, start)).slice(0, 3);
  }
  const tickTimer = autoStart ? setInterval(() => void tick(), 3000) : null;
  tickTimer?.unref();
  function settings() {
    const row = get.get(),
      cfg = row ? JSON.parse(row.config) : empty;
    const token = unseal(row?.secret_box, key());
    return {
      ...cfg,
      revision: row?.revision ?? 0,
      enabled: !!row?.enabled && !!token,
      configured: !!row?.enabled,
      has_token: !!row?.secret_box,
      token
    };
  }
  function retirementNeeded(c, row) {
    if (!c.enabled || row.revision !== c.revision || row.outcome === 'revoked') return true;
    try {
      const j = inspect(row.job_id, c);
      return (
        (ownerScoped && row.exact === 1 && (!c.dm_approvals || !j?.dm_recipient || j.web_only)) ||
        j?.status !== 'pending' ||
        j.expires <= Date.now() ||
        j.binding !== row.binding ||
        (!ownerScoped && !c.approvers.every(a => adminId(a.username) === a.user_id))
      );
    } catch {
      return true;
    }
  }
  function summary() {
    const { token, ...cfg } = settings();
    const known = db.prepare('SELECT * FROM discord_deliveries WHERE finished=0 AND message_id IS NOT NULL').all();
    return {
      ...cfg,
      connected: ready && connectRevision === cfg.revision,
      status: cfg.enabled ? status : 'Disabled',
      can_store_secret: !!key(),
      cleanup_pending: known.filter(row => retirementNeeded(cfg, row)).length,
      delivery_uncertain: db
        .prepare(
          "SELECT COUNT(*) n FROM discord_deliveries WHERE message_id IS NULL AND (finished=0 OR outcome='uncertain_aged')"
        )
        .get().n
    };
  }
  function authorizedDecision(record) {
    if (closed || !record) return false;
    const c = settings();
    if (
      !c.enabled ||
      c.disclose_destination !== true ||
      record.revision !== c.revision ||
      !c.approvers.some(
        a => a.discord_id === record.discord_id && a.user_id === record.user_id && adminId(a.username) === a.user_id
      )
    )
      return false;
    if (!ownerScoped) return record.channel_id === c.channel_id;
    if (
      !isLinked(record.user_id, record.discord_id) ||
      !c.dm_approvals ||
      record.channel_id === c.channel_id ||
      !snow(record.channel_id)
    )
      return false;
    const permitted = sessionDecisions.get(record.job_id);
    if (
      !permitted ||
      permitted.binding !== record.binding ||
      permitted.user_id !== record.user_id ||
      permitted.discord_id !== record.discord_id ||
      permitted.channel_id !== record.channel_id ||
      permitted.revision !== record.revision
    )
      return false;
    const delivery = rowFor(record.job_id);
    return !!(
      delivery?.message_id &&
      delivery.revision === c.revision &&
      delivery.channel_id === record.channel_id &&
      delivery.exact === 1 &&
      delivery.binding === record.binding
    );
  }
  function consumeDecision(record) {
    const ok = authorizedDecision(record);
    sessionDecisions.delete(record.job_id);
    return ok;
  }
  function save(data) {
    const old = settings();
    if (!Number.isInteger(data.revision) || data.revision !== old.revision)
      bad('Discord settings changed. Refresh before saving.', 409);
    if (typeof data.enabled !== 'boolean') bad('Invalid Discord mode');
    let config = {
      guild_id: old.guild_id,
      channel_id: old.channel_id,
      web_url: old.web_url,
      approvers: old.approvers,
      disclose: old.disclose,
      disclose_destination: old.disclose_destination === true,
      dm_approvals: old.dm_approvals === true,
      command_mode: old.command_mode ?? 'selected',
      lease_approvals: old.lease_approvals === true
    };
    let box = get.get()?.secret_box ?? null;
    if (data.enabled) {
      if (!snow(data.guild_id) || !snow(data.channel_id)) bad('Enter valid server and channel IDs');
      const web_url = linkOf(data.web_url);
      if (web_url === null) bad('WebUI URL must be an HTTPS origin');
      if (!Array.isArray(data.approvers) || !data.approvers.length || data.approvers.length > 20)
        bad('Map 1–20 Discord approvers');
      const approvers = data.approvers.map(x => {
        if (!snow(x?.discord_id) || typeof x.username !== 'string') bad('Invalid approver mapping');
        const id = adminId(x.username);
        if (!id)
          bad(
            ownerScoped
              ? 'Approver must be an active human gateway account with completed setup'
              : 'Approver must be an active human gateway administrator'
          );
        return { discord_id: x.discord_id, username: x.username, user_id: id };
      });
      if (
        new Set(approvers.map(x => x.discord_id)).size !== approvers.length ||
        new Set(approvers.map(x => x.user_id)).size !== approvers.length
      )
        bad('Duplicate approver mapping');
      if (!Array.isArray(data.disclose) || data.disclose.length > 50 || data.disclose.some(cmd => !allowedCommand(cmd)))
        bad('Disclosure entries must be exact supported command forms (maximum 50)');
      if (data.disclose_destination !== undefined && typeof data.disclose_destination !== 'boolean')
        bad('Invalid destination disclosure');
      if (data.dm_approvals !== undefined && typeof data.dm_approvals !== 'boolean')
        bad('Invalid Discord DM approval mode');
      const command_mode = data.command_mode ?? 'selected';
      if (
        !['none', 'selected', 'all'].includes(command_mode) ||
        (data.lease_approvals !== undefined && typeof data.lease_approvals !== 'boolean')
      )
        bad('Invalid Discord approval mode');
      const lease_approvals = ownerScoped && data.lease_approvals === true;
      if (!ownerScoped && (command_mode !== 'selected' || lease_approvals)) bad('Unsupported Discord approval mode');
      if (
        ownerScoped &&
        data.dm_approvals &&
        (!data.disclose_destination ||
          !(command_mode === 'all' || (command_mode === 'selected' && data.disclose.length) || lease_approvals))
      )
        bad('DM approvals require destination disclosure and an enabled decision type');
      config = {
        dm_approvals: ownerScoped && data.dm_approvals === true,
        command_mode,
        lease_approvals,
        guild_id: data.guild_id,
        channel_id: data.channel_id,
        web_url,
        approvers,
        disclose: [...new Set(data.disclose)],
        disclose_destination: data.disclose_destination === true
      };
    }
    if (ownerScoped) config.owner_scoped_notices = true;
    if (Object.hasOwn(data, 'token')) {
      if (data.token === null) {
        if (data.enabled) bad('Disable Discord before removing its token');
        box = null;
      } else {
        if (!data.enabled || !tokenOk(data.token)) bad('Invalid bot token');
        const root = key();
        if (!root) bad('Settings encryption key unavailable');
        box = seal(data.token, root);
      }
    }
    if (data.enabled && !unseal(box, key())) bad('A valid saved bot token is required');
    if (Object.hasOwn(data, 'token')) db.exec('DELETE FROM discord_owner_links');
    for (const link of db.prepare('SELECT user_id,discord_id FROM discord_owner_links').all())
      if (!config.approvers.some(a => a.user_id === link.user_id && a.discord_id === link.discord_id))
        db.prepare('DELETE FROM discord_owner_links WHERE user_id=?').run(link.user_id);
    db.prepare(
      'INSERT INTO discord_settings VALUES(1,1,?,?,?) ON CONFLICT(id) DO UPDATE SET revision=revision+1,enabled=excluded.enabled,config=excluded.config,secret_box=excluded.secret_box'
    ).run(data.enabled ? 1 : 0, JSON.stringify(config), box);
    return summary();
  }
  function disconnect(delay = 10000) {
    generation++;
    sessionDecisions.clear();
    pairings.clear();
    ready = false;
    botId = null;
    connectRevision = null;
    seq = null;
    ack = true;
    if (heartbeat) clearInterval(heartbeat);
    heartbeat = null;
    if (handshake) clearTimeout(handshake);
    handshake = null;
    if (socket) {
      const old = socket;
      socket = null;
      try {
        old.terminate();
      } catch {}
    }
    reconnectAt = Date.now() + delay;
    status = 'Disconnected';
  }
  function changed() {
    disconnect(0);
  }
  function isLinked(userId, discordId) {
    if (closed || !ready || !botId || !linkedActor(userId)) return false;
    const link = links.get(userId);
    return link?.discord_id === discordId && link.bot_id === botId;
  }
  function linkState(userId) {
    const c = settings(),
      mapped = c.approvers.find(a => a.user_id === userId && adminId(a.username) === userId),
      link = links.get(userId);
    return {
      available: !!mapped && c.enabled && c.dm_approvals === true,
      discord_id: mapped?.discord_id ?? null,
      linked: !!link && link.discord_id === mapped?.discord_id && (!botId || link.bot_id === botId)
    };
  }
  async function startLink(actor, stillActive) {
    const c = settings(),
      mapped = c.approvers.find(a => a.user_id === actor.id && adminId(a.username) === actor.id),
      now = Date.now();
    if (!c.enabled || !c.dm_approvals || !ready || !mapped || !stillActive())
      bad('Discord DM pairing unavailable', 409);
    for (const [uid, item] of pairings) if (item.expires <= now) pairings.delete(uid);
    if (pairings.size >= 100 || pairings.get(actor.id)?.resendAfter > now)
      bad('Wait before requesting another Discord code', 429);
    const code = crypto.randomBytes(8).toString('hex');
    const challenge = {
      code,
      session: actor.sessionHash,
      expires: now + 300000,
      resendAfter: now + 60000,
      tries: 0,
      revision: c.revision,
      bot: botId,
      recipient: mapped.discord_id,
      sent: false
    };
    pairings.set(actor.id, challenge);
    const live = () =>
      pairings.get(actor.id) === challenge &&
      current(c) &&
      ready &&
      botId === challenge.bot &&
      stillActive() &&
      Date.now() < challenge.expires;
    try {
      const dm = await transport(c.token, 'POST', '/users/@me/channels', { recipient_id: mapped.discord_id });
      if (!privateDM(dm, mapped.discord_id) || !live()) throw Error('Pairing unavailable');
      await transport(c.token, 'POST', '/channels/' + dm.id + '/messages', {
        content:
          'SSH Gateway pairing code: `' +
          code +
          '`\nEnter it only in the gateway account where you requested it. It expires in five minutes. Ignore it if you did not request it.',
        allowed_mentions: { parse: [] }
      });
      if (!live()) throw Error('Pairing changed');
      challenge.sent = true;
    } catch {
      challenge.code = null;
      bad('Discord did not complete pairing. Check bot DMs and retry later.', 409);
    }
    return { ok: true };
  }
  function invalidateOwnerDecisions(userId) {
    // Removing or replacing a link permanently revokes any unconsumed consent.
    // Approval belongs to the previously verified link, not just its user ID.
    let revoked = 0;
    for (const [id, record] of sessionDecisions)
      if (record.user_id === userId && sessionDecisions.delete(id)) revoked++;
    return revoked;
  }
  function finishLink(actor, code) {
    const item = pairings.get(actor.id),
      c = settings();
    const mapped = c.approvers.find(a => a.user_id === actor.id && adminId(a.username) === actor.id);
    if (
      !item?.sent ||
      item.session !== actor.sessionHash ||
      item.expires <= Date.now() ||
      !c.enabled ||
      !c.dm_approvals ||
      !ready ||
      item.revision !== c.revision ||
      item.bot !== botId ||
      item.recipient !== mapped?.discord_id ||
      ++item.tries > 5
    )
      bad('Discord code invalid or expired', 409);
    const value = typeof code === 'string' ? code.trim().toLowerCase() : '';
    if (!/^[0-9a-f]{16}$/.test(value) || !crypto.timingSafeEqual(Buffer.from(value), Buffer.from(item.code)))
      bad('Discord code invalid or expired', 409);
    pairings.delete(actor.id);
    invalidateOwnerDecisions(actor.id);
    db.prepare('INSERT OR REPLACE INTO discord_owner_links(user_id,discord_id,bot_id) VALUES(?,?,?)').run(
      actor.id,
      item.recipient,
      item.bot
    );
    audit?.('user:' + actor.id, 'discord.link', 'discord');
    return linkState(actor.id);
  }
  function unlink(userId) {
    pairings.delete(userId);
    const revoked_pending = invalidateOwnerDecisions(userId);
    db.prepare('DELETE FROM discord_owner_links WHERE user_id=?').run(userId);
    audit?.('user:' + userId, 'discord.unlink', 'discord');
    return { ...linkState(userId), revoked_pending };
  }
  function current(c) {
    if (closed) return false;
    const live = settings();
    return live.enabled && live.revision === c.revision && live.token === c.token;
  }
  async function check(c) {
    if (!c.enabled) throw Error('Discord is disabled or token unavailable');
    const me = await transport(c.token, 'GET', '/users/@me');
    if (!me?.bot || !snow(me.id)) throw Error('Discord bot identity unavailable');
    const channel = await transport(c.token, 'GET', '/channels/' + c.channel_id);
    if (!privateChannel(channel, c)) throw Error('Use a private guild text channel with @everyone View Channel denied');
    return me.id;
  }
  async function test() {
    const c = settings();
    try {
      await check(c);
      return current(c) ? { ok: true } : { ok: false, error: 'Discord settings changed' };
    } catch (e) {
      const reason =
        typeof e?.message === 'string' &&
        /^(?:Discord is disabled or token unavailable|Discord bot identity unavailable|Use a private guild text channel with @everyone View Channel denied|Discord request failed \([1-5][0-9]{2}\))$/.test(
          e.message
        )
          ? e.message
          : e?.name === 'TimeoutError'
            ? 'Discord API request timed out'
            : 'Discord API unavailable; check network connectivity';
      return { ok: false, error: reason };
    }
  }
  const rowFor = id => db.prepare('SELECT * FROM discord_deliveries WHERE job_id=?').get(id);
  async function interact(c, interaction) {
    // Only the authenticated outbound Gateway dispatch calls this function.
    if (
      (ownerScoped && !c.dm_approvals) ||
      !c.disclose_destination ||
      !current(c) ||
      !ready ||
      interaction?.type !== 3 ||
      !snow(interaction.id) ||
      !interactionTokenOk(interaction.token) ||
      interaction.application_id !== botId
    )
      return;
    const match = /^sg:([ad]):((?:lease:)?[a-f0-9-]{36})$/.exec(interaction.data?.custom_id || '');
    if (!match) return;
    const id = match[2],
      actor = ownerScoped ? interaction.user : interaction.member?.user,
      uid = actor?.id;
    const eventChannel = interaction.channel_id ?? interaction.channel?.id;
    const destination = ownerScoped ? eventChannel : c.channel_id;
    const mapped = c.approvers.find(x => x.discord_id === uid),
      eventGeneration = generation;
    const authorized = () => {
      if (
        eventGeneration !== generation ||
        !current(c) ||
        !ready ||
        !snow(destination) ||
        eventChannel !== destination ||
        (interaction.channel?.id != null && interaction.channel.id !== destination) ||
        (ownerScoped
          ? interaction.guild_id != null || interaction.member != null
          : interaction.guild_id !== c.guild_id) ||
        interaction.message?.author?.id !== botId ||
        !mapped ||
        actor?.bot ||
        adminId(mapped.username) !== mapped.user_id
      )
        return false;
      const delivery = rowFor(id),
        job = inspect(id, c);
      return !!(
        delivery?.message_id &&
        interaction.message.id === delivery.message_id &&
        delivery.channel_id === destination &&
        delivery.revision === c.revision &&
        delivery.exact === 1 &&
        !delivery.finished &&
        job &&
        (ownerScoped
          ? !job.web_only && job.dm_recipient === uid && job.approver_id === mapped.user_id
          : job.owner_id !== mapped.user_id) &&
        job.binding === delivery.binding &&
        job.status === 'pending' &&
        job.expires > Date.now()
      );
    };
    const callback = '/interactions/' + interaction.id + '/' + interaction.token + '/callback';
    if (!authorized()) {
      try {
        await transport(null, 'POST', callback, {
          type: 4,
          data: {
            content: 'Request unavailable or not authorized. Use WebUI.',
            flags: 64,
            allowed_mentions: { parse: [] }
          }
        });
      } catch {}
      return;
    }
    // Acknowledge within Discord's deadline before attempting a decision.
    try {
      await transport(null, 'POST', callback, { type: 6 });
    } catch {
      return;
    }
    if (!authorized()) return;
    try {
      const channel = await transport(c.token, 'GET', '/channels/' + destination);
      if (!(ownerScoped ? privateDM(channel, uid, destination) : privateChannel(channel, c)) || !authorized()) return;
      // Live consent may wait for a worker slot, but must never survive
      // a Discord reconnect or process restart.
      const decision = {
        job_id: id,
        binding: rowFor(id).binding,
        user_id: mapped.user_id,
        approve: match[1] === 'a',
        discord_id: uid,
        channel_id: destination,
        revision: c.revision
      };
      if (ownerScoped) sessionDecisions.set(id, { ...decision, expires: inspect(id, c).expires });
      try {
        decide(decision);
      } catch (error) {
        sessionDecisions.delete(id);
        throw error;
      }
      if (!decision.approve || id.startsWith('lease:')) sessionDecisions.delete(id);
    } catch {
      /* A concurrent WebUI decision or revocation wins. */
    }
  }
  function open(c, expectedBot) {
    const gen = ++generation;
    connectRevision = c.revision;
    status = 'Connecting';
    let ws;
    try {
      ws = connect('wss://gateway.discord.gg/?v=10&encoding=json');
      socket = ws;
    } catch {
      disconnect();
      return;
    }
    const live = () => !closed && generation === gen && socket === ws && current(c);
    handshake = setTimeout(() => {
      if (live() && !ready) disconnect(15000);
    }, 15000);
    handshake.unref();
    const send = data => {
      if (live() && ws.readyState === 1) ws.send(JSON.stringify(data));
    };
    const pulse = () => {
      if (!live()) return;
      if (!ack) {
        disconnect();
        return;
      }
      ack = false;
      send({ op: 1, d: seq });
    };
    ws.on('message', raw => {
      if (!live()) return;
      let event;
      try {
        event = JSON.parse(raw.toString());
      } catch {
        disconnect();
        return;
      }
      if (Number.isInteger(event.s)) seq = event.s;
      if (event.op === 10) {
        const interval = event.d?.heartbeat_interval;
        if (!Number.isFinite(interval) || interval < 1000 || interval > 120000 || heartbeat) {
          disconnect();
          return;
        }
        heartbeat = setInterval(pulse, interval);
        heartbeat.unref();
        pulse();
        send({
          op: 2,
          d: {
            token: c.token,
            intents: 0,
            properties: { os: process.platform, browser: 'ssh-gateway', device: 'ssh-gateway' }
          }
        });
      } else if (event.op === 11) ack = true;
      else if (event.op === 1) {
        send({ op: 1, d: seq });
      } else if (event.op === 7 || event.op === 9) disconnect(15000);
      else if (event.op === 0 && event.t === 'READY') {
        if (event.d?.user?.id !== expectedBot || !event.d.user.bot) {
          disconnect();
          return;
        }
        botId = expectedBot;
        ready = true;
        status = 'Connected';
        clearTimeout(handshake);
        handshake = null;
      } else if (event.op === 0 && event.t === 'INTERACTION_CREATE' && ready && interactions.size < 8) {
        const pending = interact(c, event.d).catch(() => {});
        interactions.add(pending);
        void pending.finally(() => interactions.delete(pending));
      }
    });
    ws.on('error', () => {
      if (live()) disconnect();
    });
    ws.on('close', () => {
      if (live()) disconnect(15000);
    });
  }
  async function tick() {
    if (busy || closed) return;
    busy = true;
    try {
      const c = settings();
      if (pendingRevision !== c.revision) {
        pendingRevision = c.revision;
        pendingBatch = [];
      }
      // A lost receipt cannot authorize a decision or be cleaned up by message ID.
      // After one hour, release only its capacity slot, keep its no-resend row and
      // retain the uncertainty warning for as long as the record is retained.
      db.prepare(
        "UPDATE discord_deliveries SET finished=1,outcome='uncertain_aged' WHERE finished=0 AND message_id IS NULL AND reserved_at<=?"
      ).run(clock() - UNCERTAIN_AGE_MS);
      for (const [id, record] of sessionDecisions)
        if (
          record.expires <= Date.now() ||
          record.revision !== c.revision ||
          db.prepare('SELECT status FROM jobs WHERE id=?').get(id)?.status !== 'queued'
        )
          sessionDecisions.delete(id);
      // Retire stale messages even if delivery is disabled or the channel changed.
      // A removed/replaced token may no longer own them; retain the warning rather than pretending deletion succeeded.
      if (c.token)
        for (const row of cleanupBatch(c)) {
          try {
            await transport(c.token, 'PATCH', '/channels/' + row.channel_id + '/messages/' + row.message_id, {
              content: 'SSH request closed. Review history in WebUI.',
              embeds: [],
              components: [],
              allowed_mentions: { parse: [] }
            });
            db.prepare('UPDATE discord_deliveries SET finished=1 WHERE job_id=?').run(row.job_id);
          } catch {
            /* Keep outstanding for retry and operator visibility. */
          }
          if (settings().revision !== c.revision) return;
        }
      if (!c.enabled) {
        if (socket) disconnect(0);
        return;
      }
      if (socket && connectRevision !== c.revision) disconnect(0);
      if (!socket && Date.now() >= reconnectAt) {
        try {
          const expectedBot = await check(c);
          if (current(c)) open(c, expectedBot);
        } catch {
          status = 'Bot/channel unavailable';
          reconnectAt = Date.now() + 30000;
        }
      }
      if (!ready || !current(c)) return;
      // Check channel privacy before disclosure; a channel can be made public after setup.
      const channel = await transport(c.token, 'GET', '/channels/' + c.channel_id);
      if (
        !current(c) ||
        !privateChannel(channel, c) ||
        (!ownerScoped && !c.approvers.every(a => adminId(a.username) === a.user_id))
      ) {
        // Privacy or audience changed: invalidate all outstanding buttons before cleanup.
        if (current(c)) db.prepare('UPDATE discord_settings SET enabled=0,revision=revision+1 WHERE id=1').run();
        disconnect(30000);
        return;
      }
      if (clock() < notificationRetryAt) {
        status = 'Notifications rate limited; use WebUI';
        return;
      }
      const capacity =
        DELIVERY_LIMIT - db.prepare('SELECT COUNT(*) n FROM discord_deliveries WHERE finished=0').get().n;
      if (capacity <= 0) {
        status = 'Notification backlog full; review cleanup in WebUI';
        return;
      }
      status = 'Connected';
      // The selector advances its cursors when it returns a batch. Keep only
      // unattempted IDs (at most six), even if a rate limit interrupts this tick.
      // Revalidate each ID and current settings before any reservation or send.
      if (!pendingBatch.length) {
        const pending = pendingJobs
          ? pendingJobs(c, capacity)
          : db
              .prepare(
                "SELECT id FROM jobs WHERE status='pending' AND created<=? AND expires>? AND NOT EXISTS(SELECT 1 FROM discord_deliveries d WHERE d.job_id=jobs.id) ORDER BY created LIMIT 3"
              )
              .all(Date.now() - 3000, Date.now());
        pendingBatch = pending.slice(0, Math.min(capacity, 6)).map(row => row.id);
      }
      for (let remaining = Math.min(capacity, pendingBatch.length); remaining > 0; remaining--) {
        if (!current(c)) return;
        const id = pendingBatch.shift(),
          j = inspect(id, c);
        if (!j || j.status !== 'pending' || !j.binding || j.expires <= Date.now()) continue;
        const n = notification(j, c);
        let destination = c.channel_id;
        // Reserve before any request, including DM creation: repeated failures must
        // not spin or duplicate delivery. A failed DM never falls back to a channel.
        const reserve = db
          .prepare(
            'INSERT OR IGNORE INTO discord_deliveries(job_id,revision,binding,exact,channel_id,reserved_at) VALUES(?,?,?,?,?,?)'
          )
          .run(id, c.revision, j.binding, n.exact ? 1 : 0, destination, clock());
        if (!reserve.changes) continue;
        if (ownerScoped && n.exact) {
          try {
            if (!c.dm_approvals || !snow(j.dm_recipient)) throw Error('No DM recipient');
            const dm = await transport(c.token, 'POST', '/users/@me/channels', { recipient_id: j.dm_recipient });
            const fresh = current(c) && inspect(id, c);
            if (
              !privateDM(dm, j.dm_recipient) ||
              !fresh ||
              fresh.web_only ||
              fresh.binding !== j.binding ||
              fresh.dm_recipient !== j.dm_recipient
            )
              throw Error('DM recipient unavailable');
            destination = dm.id;
            db.prepare('UPDATE discord_deliveries SET channel_id=? WHERE job_id=?').run(destination, id);
          } catch (error) {
            // No message POST was attempted, so this reservation is safe to retire.
            db.prepare("UPDATE discord_deliveries SET finished=1,outcome='rejected' WHERE job_id=?").run(id);
            if (error?.discordHttpStatus === 429) {
              notificationRetryAt = clock() + retryDelay(error.retryAfter);
              status = 'Notifications rate limited; use WebUI';
              break;
            }
            continue;
          }
        }
        try {
          const m = await transport(c.token, 'POST', '/channels/' + destination + '/messages', n.payload);
          if (snow(m?.id) && m.channel_id === destination)
            db.prepare('UPDATE discord_deliveries SET message_id=? WHERE job_id=?').run(m.id, id);
        } catch (error) {
          if (definiteMessageFailure(error))
            db.prepare("UPDATE discord_deliveries SET finished=1,outcome='rejected' WHERE job_id=?").run(id);
          // Network errors, 5xx and unrecognized outcomes remain uncertain, not
          // eligible for retry. A rate limit defers later notifications, not this job.
          if (error?.discordHttpStatus === 429) {
            notificationRetryAt = clock() + retryDelay(error.retryAfter);
            status = 'Notifications rate limited; use WebUI';
            break;
          }
        }
      }
    } catch {
      status = 'Discord unavailable';
      disconnect(30000);
    } finally {
      busy = false;
    }
  }
  async function shutdown() {
    closed = true;
    if (tickTimer) clearInterval(tickTimer);
    disconnect();
    while (busy) await new Promise(resolve => setTimeout(resolve, 25));
    await Promise.allSettled([...interactions]);
  }
  return {
    summary,
    save,
    changed,
    test,
    tick,
    shutdown,
    authorizedDecision,
    consumeDecision,
    isLinked,
    linkState,
    startLink,
    finishLink,
    unlink,
    decisionSettings: () => {
      const { token, ...config } = settings();
      return config;
    }
  };
}
module.exports = { install, notification, allowedCommand, privateChannel, canDiscloseCommand, exactText };
