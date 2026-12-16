'use strict';

// Optional human-facing Web SSH manager features. MCP authentication and agent ACLs
// remain separate: browser sessions require an independently authenticated admin.
const path = require('node:path');
const crypto = require('node:crypto');
const { StringDecoder } = require('node:string_decoder');
const { WebSocketServer, WebSocket } = require('ws');
const telemetry = require('./telemetry');
const { createTerminalInput } = require('./terminal-input');
const { actorName } = require('../core/principal');
const { sshFailureStage, terminalFailureFrame, promiseSSH, parseKnownHostKeys } = require('./connection');
const { rawUpload, attachment } = require('../http/file-transfer');
const { createSftp, validateRemotePath } = require('./sftp');

const MAX_SESSIONS = 8;
const MAX_ACCOUNT_SESSIONS = 4;
const IDLE_TIMEOUT_MS = 15 * 60 * 1000;
const TICKET_TTL_MS = 30 * 1000;
const OUTPUT_RECHECK_MS = 250;

function ensureSchema(db) {
  const columns = db
    .prepare('PRAGMA table_info(hosts)')
    .all()
    .map(c => c.name);
  if (!columns.includes('folder')) db.exec("ALTER TABLE hosts ADD COLUMN folder TEXT NOT NULL DEFAULT ''");
  if (!columns.includes('favorite')) db.exec('ALTER TABLE hosts ADD COLUMN favorite INTEGER NOT NULL DEFAULT 0');
  if (!columns.includes('last_connected')) db.exec('ALTER TABLE hosts ADD COLUMN last_connected INTEGER');
}

function validateIdentity(value) {
  if (!Number.isSafeInteger(value) || value < 1 || value > 2147483647)
    throw Object.assign(new Error('Invalid SSH identity'), { status: 400 });
  return value;
}

function installWebFeatures(server, deps) {
  const { db, DIR, one, many, exec, audit, webAuth, retention, transaction } = deps;
  ensureSchema(db);
  const knownHosts = process.env.SSH_KNOWN_HOSTS || path.resolve(DIR, 'known_hosts');
  const getTarget = id =>
    retention?.failed() || (deps.managed && !deps.managed.canConnect(id))
      ? null
      : one(
          'SELECT i.id,i.username,i.key_path,h.id host_id,h.name host_name,h.address,h.port FROM identities i ' +
            'JOIN hosts h ON h.id=i.host_id WHERE i.id=? AND i.enabled=1 AND h.enabled=1',
          id
        );
  const sessions = new Map();
  const tickets = new Map();
  const accountUse = (actorId, entries) => [...entries.values()].filter(e => e.actor.id === actorId).length;
  let shuttingDown = false;
  const safeAudit = (...args) => {
    if (!shuttingDown) audit(...args);
  };
  const backgroundAudit = (...args) => {
    try {
      safeAudit(...args);
    } catch {
      retention?.fault();
    }
  };
  const wss = new WebSocketServer({
    noServer: true,
    maxPayload: 32768,
    perMessageDeflate: false,
    handleProtocols: protocols => (protocols.has('ssh-gateway') ? 'ssh-gateway' : false)
  });
  const keyHash = token => crypto.createHash('sha256').update(token).digest('hex');
  const expiredTickets = () => {
    for (const [k, t] of tickets) if (t.expires < Date.now()) tickets.delete(k);
  };

  function authorized(entry) {
    const actor = entry?.actor;
    try {
      return (
        actor &&
        webAuth.stillActive(actor) &&
        webAuth.scope(actor, 'ssh:connect') &&
        webAuth.canIdentity(actor, entry.identity) &&
        !!getTarget(entry.identity)
      );
    } catch {
      return false;
    }
  }
  // Explicit revocation stops sessions immediately; this only bounds how long
  // output may reuse a verdict before other state changes are noticed.
  function outputAuthorized(session) {
    const now = Date.now();
    if (session.authorizedUntil > now) return true;
    if (!authorized(session)) return false;
    session.authorizedUntil = now + OUTPUT_RECHECK_MS;
    return true;
  }
  function stopSession(id, session, reason, initiator = 'system', closeReason) {
    session.input?.stop();
    sessions.delete(id);
    handleSftp.revoke(slot => slot.session === session);
    session.controller?.abort();
    try {
      if (closeReason) session.ws.close(1008, closeReason);
      else session.ws.terminate();
    } catch {}
    try {
      session.conn?.end();
    } catch {}
    backgroundAudit(
      initiator,
      'terminal.revoke',
      JSON.stringify({ session_id: id, identity_id: session.identity, owner: actorName(session.actor), reason })
    );
  }
  function revokeMatching(matches, reason, initiator) {
    for (const [id, t] of tickets) if (matches(t)) tickets.delete(id);
    for (const [id, session] of sessions) if (matches(session)) stopSession(id, session, reason, initiator);
    handleSftp.revoke(matches);
  }
  function revokeUserSessions(userId = null, initiator = 'system') {
    revokeMatching(s => userId === null || s.actor.id === userId, 'user', initiator);
  }
  function revokeLostAccountAccess(userId, identityId, initiator = 'system') {
    const affected = s => s.actor.id === userId && (identityId === null || s.identity === identityId);
    revokeMatching(
      s => affected(s) && !webAuth.hasIdentityPermission(userId, s.identity, s.permission || 'ssh:connect'),
      'grant',
      initiator
    );
  }
  function revokeSessions(identityId = null, initiator = 'system') {
    revokeMatching(s => identityId === null || s.identity === identityId, 'identity', initiator);
  }
  function revokeCredential(actor, initiator = actorName(actor)) {
    revokeMatching(
      s =>
        s.actor.source === actor.source &&
        (actor.source === 'key' ? s.actor.key_id === actor.key_id : s.actor.sessionHash === actor.sessionHash),
      'credential',
      initiator
    );
  }

  server.on('upgrade', (req, socket, head) => {
    try {
      if (shuttingDown) return socket.destroy();
      const pathname = new URL(req.url, 'http://localhost').pathname;
      if (pathname === '/ws/serial' && deps.serialWeb) return deps.serialWeb.upgrade(req, socket, head);
      if (pathname !== '/ws/terminal') return socket.destroy();
      const origin = req.headers.origin;
      if (!origin || new URL(origin).host !== req.headers.host) return socket.destroy();
      const protocols = String(req.headers['sec-websocket-protocol'] || '')
        .split(',')
        .map(s => s.trim());
      const bearer = protocols.find(p => /^sgt\.[A-Za-z0-9_-]{32,128}$/.test(p));
      if (!protocols.includes('ssh-gateway') || !bearer) return socket.destroy();
      const token = bearer.slice(4);
      const entry = tickets.get(keyHash(token));
      tickets.delete(keyHash(token)); // single-use, consumed even when the attempt fails
      const redeemer = webAuth.authenticate(req, false);
      const issuer = entry?.actor;
      const sameCredential =
        !!issuer &&
        !!redeemer &&
        issuer.id === redeemer.id &&
        issuer.source === redeemer.source &&
        (issuer.source === 'session'
          ? !req.headers.authorization && issuer.sessionHash === redeemer.sessionHash
          : issuer.source === 'key' && issuer.key_id === redeemer.key_id);
      if (
        !entry ||
        !sameCredential ||
        entry.expires <= Date.now() ||
        !getTarget(entry.identity) ||
        !authorized(entry) ||
        sessions.size >= MAX_SESSIONS ||
        accountUse(entry.actor.id, sessions) >= MAX_ACCOUNT_SESSIONS
      )
        return socket.destroy();
      wss.handleUpgrade(req, socket, head, ws => {
        const sessionId = crypto.randomUUID();
        const session = {
          ws,
          conn: null,
          identity: entry.identity,
          actor: entry.actor,
          lastActive: Date.now(),
          controller: new AbortController()
        };
        sessions.set(sessionId, session);
        const emit = msg => {
          if (ws.readyState !== WebSocket.OPEN) return;
          if (sessions.get(sessionId) !== session || !outputAuthorized(session)) {
            stopSession(sessionId, session, 'authority');
            return;
          }
          if (ws.bufferedAmount > 1024 * 1024) {
            ws.terminate();
            try {
              session.conn?.end();
            } catch {}
            return;
          }
          ws.send(JSON.stringify(msg));
        };
        ws.on('close', () => {
          sessions.delete(sessionId);
          session.input?.stop();
          handleSftp.revoke(slot => slot.session === session);
          try {
            session.conn?.end();
          } catch {}
          session.controller.abort();
          backgroundAudit(actorName(session.actor), 'terminal.close', sessionId);
        });
        ws.on('error', () => {
          try {
            session.conn?.end();
          } catch {}
        });
        promiseSSH(entry.identity, getTarget, knownHosts, DIR, session.controller.signal)
          .then(({ conn, t }) => {
            if (!sessions.has(sessionId) || !getTarget(entry.identity) || !authorized(entry)) return conn.end();
            session.conn = conn;
            const shellOptions = {
              term: 'xterm-256color',
              cols: entry.cols,
              rows: entry.rows
            };
            conn.shell(shellOptions, (error, stream) => {
              if (error) {
                emit(terminalFailureFrame('terminal_startup'));
                return ws.close(1011);
              }
              if (sessions.get(sessionId) !== session || !authorized(session)) {
                stream.close();
                conn.end();
                return;
              }
              session.channel = stream;
              session.input = createTerminalInput(stream, {
                pause: () => ws.pause(),
                resume: () => ws.resume(),
                overflow: () => {
                  const reason = 'Terminal input buffer limit exceeded';
                  emit({ type: 'data', data: '\r\n[' + reason + ']\r\n' });
                  stopSession(sessionId, session, 'input-overflow', 'system', reason);
                }
              });
              try {
                exec('UPDATE hosts SET last_connected=? WHERE id=?', Date.now(), t.host_id);
              } catch {
                retention?.fault();
                stopSession(sessionId, session, 'storage');
                return;
              }
              try {
                safeAudit(actorName(session.actor), 'terminal.open', sessionId);
              } catch {
                retention?.fault();
                stopSession(sessionId, session, 'audit');
                return;
              }
              emit({ type: 'ready', session_id: sessionId });
              const stdout = new StringDecoder('utf8'),
                stderr = new StringDecoder('utf8');
              const sendText = text => {
                if (text) emit({ type: 'data', data: text });
              };
              stream.on('data', data => sendText(stdout.write(data)));
              stream.stderr.on('data', data => sendText(stderr.write(data)));
              stream.on('close', () => {
                if (sessions.get(sessionId) === session && authorized(session) && ws.readyState === WebSocket.OPEN) {
                  sendText(stdout.end());
                  if (sessions.get(sessionId) === session && authorized(session) && ws.readyState === WebSocket.OPEN)
                    sendText(stderr.end());
                }
                session.input?.stop();
                session.channel = null;
                sessions.delete(sessionId);
                handleSftp.revoke(slot => slot.session === session);
                conn.end();
                ws.close(1000, 'SSH shell closed');
              });
              stream.on('error', () => emit(terminalFailureFrame('terminal_io')));
            });
            conn.on('close', () => {
              session.input?.stop();
              session.channel = null;
              sessions.delete(sessionId);
              handleSftp.revoke(slot => slot.session === session);
              ws.close(1000, 'SSH disconnected');
            });
          })
          .catch(error => {
            emit(terminalFailureFrame(sshFailureStage(error)));
            ws.close(1011, 'SSH connection failed');
          });
        ws.on('message', raw => {
          let value;
          try {
            value = JSON.parse(raw.toString());
          } catch {
            return ws.close(1003);
          }
          if (sessions.get(sessionId) !== session) return;
          if (!authorized(session)) {
            stopSession(sessionId, session, 'authority');
            return;
          }
          if (value?.type === 'telemetry') {
            const live = () =>
              sessions.get(sessionId) === session &&
              session.channel &&
              ws.readyState === WebSocket.OPEN &&
              authorized(session) &&
              getTarget(session.identity);
            telemetry
              .sampleSession(session, live)
              .then(result => {
                if (result && live()) emit({ type: 'telemetry', ...result });
              })
              .catch(() => {
                /* A closing terminal cannot receive a sample. */
              });
            return;
          }
          session.lastActive = Date.now();
          if (value?.type === 'input' && typeof value.data === 'string' && value.data.length <= 16384)
            session.input?.write(value.data);
          else if (
            value?.type === 'resize' &&
            Number.isInteger(value.cols) &&
            value.cols >= 10 &&
            value.cols <= 500 &&
            Number.isInteger(value.rows) &&
            value.rows >= 5 &&
            value.rows <= 250
          )
            session.channel?.setWindow(value.rows, value.cols, 0, 0);
          else ws.close(1003, 'Invalid terminal message');
        });
      });
    } catch {
      socket.destroy();
    }
  });
  const sessionMonitor = setInterval(() => {
    expiredTickets();
    for (const [id, session] of sessions) {
      if (Date.now() - session.lastActive > IDLE_TIMEOUT_MS || !authorized(session)) stopSession(id, session, 'expiry');
    }
  }, 1000).unref();

  const required = (id, actor, permission = 'ssh:connect') => {
    const identity = validateIdentity(id);
    if (!webAuth.stillActive(actor) || !getTarget(identity) || !webAuth.canIdentity(actor, identity, permission))
      throw Object.assign(new Error('SSH identity not granted'), { status: 403 });
    return identity;
  };
  const requestNumber = value => {
    const n = Number(value);
    if (!Number.isSafeInteger(n)) throw Object.assign(new Error('Invalid integer'), { status: 400 });
    return n;
  };

  const handleSftp = createSftp({
    fileEditor: deps.fileEditor,
    limits: deps.limits,
    DIR,
    knownHosts,
    getTarget,
    exec,
    sessions,
    authorized,
    webAuth,
    required,
    safeAudit
  });
  async function handle(req, res, pathname, body, actor) {
    if (req.method !== 'POST') return false;
    if (shuttingDown) throw Object.assign(Error('Gateway shutting down'), { status: 503 });
    if (pathname === '/api/terminal/ticket') {
      const identity = required(body.identity_id, actor);
      expiredTickets();
      const accountTerminals = accountUse(actor.id, tickets) + accountUse(actor.id, sessions);
      if (tickets.size >= 100 || accountTerminals >= MAX_ACCOUNT_SESSIONS || sessions.size >= MAX_SESSIONS)
        throw Object.assign(new Error('Terminal session limit exceeded'), { status: 429 });
      const token = crypto.randomBytes(32).toString('base64url');
      const ticket = {
        identity,
        actor: { ...actor },
        expires: Date.now() + TICKET_TTL_MS,
        cols: Math.max(10, Math.min(500, requestNumber(body.cols || 100))),
        rows: Math.max(5, Math.min(250, requestNumber(body.rows || 30)))
      };
      safeAudit(actorName(actor), 'terminal.ticket', identity);
      tickets.set(keyHash(token), ticket);
      return { ticket: token, expires_in: 30 };
    }
    if (pathname === '/api/hosts/organize') {
      const id = requestNumber(body.id),
        host = one('SELECT id FROM hosts WHERE id=? AND archived=0', id);
      if (!host || !webAuth.ownsHost(actor, id))
        throw Object.assign(new Error('Host owner session required'), { status: 403 });
      const folder = String(body.folder || '').trim();
      if (folder.length > 80 || /[\0\r\n]/.test(folder))
        throw Object.assign(new Error('Invalid folder name'), { status: 400 });
      const favorite = body.favorite === true ? 1 : 0;
      transaction(() => {
        exec('UPDATE hosts SET folder=?,favorite=? WHERE id=?', folder, favorite, id);
        safeAudit(actorName(actor), 'host.organize', id);
      });
      return { ok: true };
    }
    if (pathname === '/api/sftp/upload' && rawUpload(req)) {
      return handleSftp(pathname, body, actor, { req, res });
    }
    if (
      pathname === '/api/sftp/download' &&
      req.headers['content-type']?.split(';')[0] === 'application/x-www-form-urlencoded'
    ) {
      const name = path.posix.basename(validateRemotePath(body.path));
      const write = chunk =>
        new Promise((resolve, reject) => {
          attachment(res, name);
          res.write(chunk, error => (error ? reject(error) : resolve()));
        });
      await handleSftp(pathname, body, actor, { req, res, write });
      attachment(res, name);
      res.end();
      return true;
    }
    return handleSftp(pathname, body, actor);
  }
  async function shutdown() {
    shuttingDown = true;
    clearInterval(sessionMonitor);
    tickets.clear();
    handleSftp.revoke(() => true);
    for (const session of sessions.values()) {
      session.input?.stop();
      session.controller.abort();
      try {
        session.ws.terminate();
      } catch {}
      try {
        session.conn?.end();
      } catch {}
    }
    sessions.clear();
    await new Promise(resolve => {
      const timeout = setTimeout(resolve, 1000);
      wss.close(() => {
        clearTimeout(timeout);
        resolve();
      });
    });
  }
  return {
    handle,
    revokeSessions,
    revokeUserSessions,
    revokeCredential,
    revokeLostAccountAccess,
    sessions,
    getTarget,
    shutdown
  };
}
module.exports = { installWebFeatures, validateRemotePath, parseKnownHostKeys };
