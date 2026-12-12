'use strict';

// Optional human-facing Web SSH manager features. MCP authentication and agent ACLs
// remain separate: browser sessions require an independently authenticated admin.
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { spawnSync } = require('node:child_process');
const { Client } = require('ssh2');
const { WebSocketServer, WebSocket } = require('ws');
const telemetry=require('./terminal-telemetry');

const MAX_FILE = 8 * 1024 * 1024;
const MAX_SESSIONS = 8;
const IDLE_TIMEOUT_MS = 15 * 60 * 1000;
const TICKET_TTL_MS = 30 * 1000;

function ensureSchema(db) {
  const columns = db.prepare('PRAGMA table_info(hosts)').all().map(c => c.name);
  if (!columns.includes('folder')) db.exec("ALTER TABLE hosts ADD COLUMN folder TEXT NOT NULL DEFAULT ''");
  if (!columns.includes('favorite')) db.exec('ALTER TABLE hosts ADD COLUMN favorite INTEGER NOT NULL DEFAULT 0');
  if (!columns.includes('last_connected')) db.exec('ALTER TABLE hosts ADD COLUMN last_connected INTEGER');
}

function validateRemotePath(value) {
  if (typeof value !== 'string' || !value || value.length > 2048 ||
      /[\0\r\n]/.test(value)) throw Object.assign(new Error('Invalid remote path'), { status: 400 });
  return value;
}
function validateIdentity(value) {
  if (!Number.isSafeInteger(value) || value < 1 || value > 2147483647)
    throw Object.assign(new Error('Invalid SSH identity'), { status: 400 });
  return value;
}
function parseKnownHostKeys(knownHostsFile, host, port) {
  // ssh-keygen -F supports hashed known_hosts entries, including [host]:port.
  // We never TOFU / auto-accept unknown host keys.
  const lookup = port === 22 ? host : '[' + host + ']:' + port;
  const result = spawnSync('/usr/bin/ssh-keygen', ['-F', lookup, '-f', knownHostsFile],
    { encoding: 'utf8', timeout: 3000, maxBuffer: 128 * 1024 });
  if (result.status !== 0) return [];
  return result.stdout.split(/\r?\n/).filter(line => line && !line.startsWith('#'))
    .map(line => line.trim().split(/\s+/))
    .filter(parts => parts.length >= 3 && /^(ssh-|ecdsa-|sk-)/.test(parts[1]))
    .map(parts => parts[2]);
}
function promiseSSH(identity, getTarget, knownHosts, DIR) {
  return new Promise((resolve, reject) => {
    const t = getTarget(identity);
    if (!t) return reject(Object.assign(new Error('SSH identity or host disabled'), { status: 403 }));
    if (!/^[A-Za-z0-9][A-Za-z0-9.-]*$/.test(t.address) ||
        !/^[a-z_][a-z0-9_-]{0,31}$/.test(t.username) ||
        !path.isAbsolute(t.key_path)) return reject(new Error('Invalid SSH identity'));
    const externalKnownHosts=knownHosts;
    try{knownHosts=require('./managed-ssh').knownHostsFor(DIR,t.key_path,knownHosts);}catch(e){return reject(e);}
    if (!fs.existsSync(knownHosts)) return reject(new Error('Pinned known_hosts is missing'));
    const keys = parseKnownHostKeys(knownHosts, t.address, t.port);
    if (!keys.length) return reject(new Error('No pinned host key for this destination'));
    let algorithms;
    if(knownHosts!==externalKnownHosts){
      const hostKeyTypes=new Set();
      for(const k of keys){
        const b=Buffer.from(k,'base64');if(b.length<4)continue;
        const n=b.readUInt32BE(0);if(n>b.length-4)continue;
        const type=b.subarray(4,4+n).toString();
        if(type==='ssh-rsa'){hostKeyTypes.add('rsa-sha2-512');hostKeyTypes.add('rsa-sha2-256');}
        else if(/^(ssh-ed25519|ecdsa-sha2-nistp(?:256|384|521))$/.test(type))hostKeyTypes.add(type);
      }
      if(!hostKeyTypes.size)return reject(new Error('Unsupported pinned host key type'));
      algorithms={serverHostKey:[...hostKeyTypes]};
    }
    let key;
    try { key = fs.readFileSync(t.key_path); }
    catch { return reject(new Error('Private key is unavailable')); }
    const conn = new Client();
    let settled = false;
    const fail = error => {
      if (!settled) { settled = true; conn.end(); reject(error); }
    };
    conn.once('error', fail);
    conn.once('ready', () => {
      if (settled) return conn.end();
      settled = true;
      conn.removeListener('error', fail);
      conn.on('error', () => conn.end());
      resolve({ conn, t });
    });
    try {
      conn.connect({
        host: t.address, port: t.port, username: t.username, privateKey: key,
        ...(algorithms?{algorithms}:{}),
        readyTimeout: 8000, keepaliveInterval: 10000, keepaliveCountMax: 2,
        hostVerifier: received => Buffer.isBuffer(received) &&
          keys.some(k => {
            const pinned = Buffer.from(k, 'base64');
            return pinned.length === received.length && crypto.timingSafeEqual(pinned, received);
          })
      });
    } catch (e) { fail(e); }
  });
}

function installWebFeatures(server, deps) {
  const { db, DIR, one, many, exec, audit, webAuth } = deps;
  ensureSchema(db);
  const knownHosts = process.env.SSH_KNOWN_HOSTS || path.resolve(DIR, 'known_hosts');
  const getTarget = id => one(
    'SELECT i.id,i.username,i.key_path,h.id host_id,h.name host_name,h.address,h.port FROM identities i ' +
    'JOIN hosts h ON h.id=i.host_id WHERE i.id=? AND i.enabled=1 AND h.enabled=1', id);
  const sessions = new Map();
  const tickets = new Map();
  let shuttingDown=false;
  const safeAudit=(...args)=>{if(!shuttingDown)audit(...args);};
  const wss = new WebSocketServer({
    noServer: true, maxPayload: 32768, perMessageDeflate: false,
    handleProtocols: protocols => protocols.has('ssh-gateway') ? 'ssh-gateway' : false
  });
  const keyHash = token => crypto.createHash('sha256').update(token).digest('hex');
  const expiredTickets = () => {
    for (const [k, t] of tickets) if (t.expires < Date.now()) tickets.delete(k);
  };

  function authorized(entry){
    const actor=entry?.actor;
    return actor&&webAuth.stillActive(actor)&&webAuth.canIdentity(actor,entry.identity);
  }
  function revokeUserSessions(userId=null){
    for(const [sid,session] of sessions){
      if(userId!==null&&session.actor.id!==userId)continue;
      try{session.ws.close(4003,'User permissions changed');}catch{}
      try{session.conn?.end();}catch{}
      sessions.delete(sid);
    }
    for(const [id,t] of tickets)if(userId===null||t.actor.id===userId)tickets.delete(id);
  }
  function revokeSessions(identityId = null) {
    for (const [sessionId, session] of sessions) {
      if (identityId !== null && session.identity !== identityId) continue;
      try { session.ws.close(4003, 'Access revoked'); } catch {}
      try { session.conn?.end(); } catch {}
      sessions.delete(sessionId);
      safeAudit('admin', 'terminal.revoke', sessionId);
    }
  }

  server.on('upgrade', (req, socket, head) => {
    try {
      if (new URL(req.url, 'http://localhost').pathname !== '/ws/terminal') return socket.destroy();
      const origin = req.headers.origin;
      if (!origin || new URL(origin).host !== req.headers.host) return socket.destroy();
      const protocols = String(req.headers['sec-websocket-protocol'] || '').split(',').map(s => s.trim());
      const bearer = protocols.find(p => /^sgt\.[A-Za-z0-9_-]{32,128}$/.test(p));
      if (!protocols.includes('ssh-gateway') || !bearer) return socket.destroy();
      const token = bearer.slice(4);
      const entry = tickets.get(keyHash(token));
      tickets.delete(keyHash(token)); // single-use, consumed even when the attempt fails
      if (!entry || entry.expires < Date.now() || !getTarget(entry.identity) || !authorized(entry) ||
          sessions.size >= MAX_SESSIONS) return socket.destroy();
      wss.handleUpgrade(req, socket, head, ws => {
        const sessionId = crypto.randomUUID();
        const session = { ws, conn: null, identity: entry.identity, actor: entry.actor, lastActive: Date.now() };
        sessions.set(sessionId, session);
        const emit = msg => {
          if (ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify(msg));
        };
        ws.on('close', () => {
          sessions.delete(sessionId);
          try { session.conn?.end(); } catch {}
          safeAudit('admin', 'terminal.close', sessionId);
        });
        ws.on('error', () => {
          try { session.conn?.end(); } catch {}
        });
        promiseSSH(entry.identity, getTarget, knownHosts, DIR).then(({ conn, t }) => {
          if (!sessions.has(sessionId) || !getTarget(entry.identity) || !authorized(entry)) return conn.end();
          session.conn = conn;
          const shellOptions = {
            term: 'xterm-256color', cols: entry.cols, rows: entry.rows
          };
          conn.shell(shellOptions, (error, stream) => {
            if (error) { emit({ type: 'error', message: error.message }); return ws.close(1011); }
            if(sessions.get(sessionId)!==session||!authorized(session)){stream.close();conn.end();return;}
            session.channel = stream;
            exec('UPDATE hosts SET last_connected=? WHERE id=?', Date.now(), t.host_id);
            safeAudit('admin', 'terminal.open', sessionId);
            emit({ type: 'ready', session_id: sessionId });
            stream.on('data', data => emit({ type: 'data', data: data.toString('utf8') }));
            stream.stderr.on('data', data => emit({ type: 'data', data: data.toString('utf8') }));
            stream.on('close', () => {session.channel=null;sessions.delete(sessionId);conn.end();ws.close(1000, 'SSH shell closed');});
            stream.on('error', e => emit({ type: 'error', message: e.message }));
          });
          conn.on('close', () => {session.channel=null;sessions.delete(sessionId);ws.close(1000, 'SSH disconnected');});
        }).catch(error => {
          emit({ type: 'error', message: error.message });
          ws.close(1011, 'SSH connection failed');
        });
        ws.on('message', raw => {
          let value;
          try { value = JSON.parse(raw.toString()); } catch { return ws.close(1003); }
          if(sessions.get(sessionId)!==session||!authorized(session)||!getTarget(session.identity)){ws.close(4003,'Access revoked');try{session.conn?.end();}catch{}return;}
          if(value?.type==='telemetry'){
            const now=Date.now();
            if(!session.channel||session.telemetryBusy||now-(session.telemetryAt||0)<telemetry.INTERVAL_MS)return;
            session.telemetryAt=now;
            if((session.telemetryFailures||0)>=3){emit({type:'telemetry',unavailable:true});return;}
            session.telemetryBusy=true;
            const live=()=>sessions.get(sessionId)===session&&session.channel&&ws.readyState===WebSocket.OPEN&&authorized(session)&&getTarget(session.identity);
            telemetry.collect(session.conn,live).then(sample=>{
              if(!live())return;
              emit({type:'telemetry',metrics:telemetry.summarize(sample,session.telemetryPrevious)});
              session.telemetryPrevious=sample;session.telemetryFailures=0;
            }).catch(()=>{session.telemetryFailures=(session.telemetryFailures||0)+1;if(live())emit({type:'telemetry',unavailable:true});}).finally(()=>{session.telemetryBusy=false;});
            return;
          }
          session.lastActive=Date.now();
          if (value?.type === 'input' && typeof value.data === 'string' && value.data.length <= 16384)
            session.channel?.write(value.data);
          else if (value?.type === 'resize' &&
                   Number.isInteger(value.cols) && value.cols >= 10 && value.cols <= 500 &&
                   Number.isInteger(value.rows) && value.rows >= 5 && value.rows <= 250)
            session.channel?.setWindow(value.rows, value.cols, 0, 0);
          else ws.close(1003, 'Invalid terminal message');
        });
      });
    } catch { socket.destroy(); }
  });
  setInterval(() => {
    expiredTickets();
    for (const [id, session] of sessions) {
      if (Date.now() - session.lastActive > IDLE_TIMEOUT_MS || !getTarget(session.identity) || !authorized(session)) {
        try { session.ws.close(4000, 'Session expired or revoked'); } catch {}
        try { session.conn?.end(); } catch {}
        sessions.delete(id);
      }
    }
  }, 30000).unref();

  const httpFailure = (res, error) => {
    res.writeHead(error.status || 500, { 'content-type': 'application/json', 'cache-control': 'no-store' });
    res.end(JSON.stringify({ error: error.status ? error.message : 'SSH operation failed' }));
  };
  const required = (id,actor) => {
    const identity = validateIdentity(id);
    if (!webAuth.stillActive(actor) || !getTarget(identity) || !webAuth.canIdentity(actor,identity))
      throw Object.assign(new Error('SSH identity not granted'), { status: 403 });
    return identity;
  };
  const requestNumber = value => {
    const n = Number(value);
    if (!Number.isSafeInteger(n)) throw Object.assign(new Error('Invalid integer'), { status: 400 });
    return n;
  };
  const sftpCall = async (identity, fn) => {
    const { conn, t } = await promiseSSH(identity, getTarget, knownHosts, DIR);
    try {
      const sftp = await new Promise((resolve, reject) =>
        conn.sftp((e, session) => e ? reject(e) : resolve(session)));
      const value = await fn(sftp);
      exec('UPDATE hosts SET last_connected=? WHERE id=?', Date.now(), t.host_id);
      return value;
    } finally { conn.end(); }
  };
  const call = (sftp, method, ...args) => new Promise((resolve, reject) =>
    sftp[method](...args, (error, ...values) =>
      error ? reject(error) : resolve(values.length < 2 ? values[0] : values)));

  async function handle(req, res, pathname, body, actor) {
    if (req.method !== 'POST') return false;
    if (pathname === '/api/terminal/ticket') {
      const identity = required(body.identity_id,actor);
      expiredTickets();
      if (tickets.size >= 100 || sessions.size >= MAX_SESSIONS)
        throw Object.assign(new Error('Terminal session limit exceeded'), { status: 429 });
      const token = crypto.randomBytes(32).toString('base64url');
      tickets.set(keyHash(token), {
        identity, actor: {...actor}, expires: Date.now() + TICKET_TTL_MS,
        cols: Math.max(10, Math.min(500, requestNumber(body.cols || 100))),
        rows: Math.max(5, Math.min(250, requestNumber(body.rows || 30)))
      });
      safeAudit('admin', 'terminal.ticket', identity);
      return { ticket: token, expires_in: 30 };
    }
    if (pathname === '/api/hosts/organize') {
      const id = requestNumber(body.id), host = one('SELECT id FROM hosts WHERE id=?', id);
      if (!host) throw Object.assign(new Error('Host not found'), { status: 404 });
      const folder = String(body.folder || '').trim();
      if (folder.length > 80 || /[\0\r\n]/.test(folder))
        throw Object.assign(new Error('Invalid folder name'), { status: 400 });
      const favorite = body.favorite === true ? 1 : 0;
      exec('UPDATE hosts SET folder=?,favorite=? WHERE id=?', folder, favorite, id);
      safeAudit('admin', 'host.organize', id);
      return { ok: true };
    }
    if (!pathname.startsWith('/api/sftp/')) return false;
    const identity = required(body.identity_id,actor), remotePath = validateRemotePath(body.path);
    // Browser file operations use a channel on the exact live terminal transport.
    // Explicitly scoped API-key clients retain their independent SFTP contract.
    let session=null;
    const live=()=>session&&sessions.get(body.session_id)===session&&session.actor.source==='session'&&
        session.actor.sessionHash===actor.sessionHash&&session.identity===identity&&session.channel&&
        session.ws.readyState===WebSocket.OPEN&&authorized(session)&&webAuth.stillActive(actor)&&getTarget(identity);
    if(actor.source==='session'){
      session=sessions.get(body.session_id);
      if(!live())throw Object.assign(new Error('Connected terminal session required'),{status:403});
    }
    const runSftp=async fn=>{
      if(!session)return sftpCall(identity,fn);
      if(!live())throw Object.assign(new Error('Terminal session disconnected'),{status:403});
      if(session.fileBusy)throw Object.assign(new Error('File operation already running'),{status:429});
      session.fileBusy=true;
      let channel,timer;
      try{
        return await Promise.race([
          (async()=>{channel=await new Promise((resolve,reject)=>session.conn.sftp((e,s)=>e?reject(e):resolve(s)));
            if(!live()){channel.end();throw Object.assign(new Error('Terminal session disconnected'),{status:403});}
            const result=await fn(channel);
            if(!live())throw Object.assign(new Error('Terminal session disconnected'),{status:403});
            return result;})(),
          new Promise((_,reject)=>{timer=setTimeout(()=>{try{session.conn.end();}catch{}reject(Object.assign(new Error('File operation timed out'),{status:504}));},30000);})
        ]);
      }finally{clearTimeout(timer);try{channel?.end();}catch{}session.fileBusy=false;}
    };
    const action = pathname.slice('/api/sftp/'.length);
    if (!['list','stat','download','upload','mkdir','rename','remove'].includes(action))
      throw Object.assign(new Error('Unknown SFTP operation'), { status: 404 });
    if (action === 'upload') {
      if (typeof body.data !== 'string' || body.data.length > Math.ceil(MAX_FILE * 4 / 3) + 16 ||
          !/^[A-Za-z0-9+/]*={0,2}$/.test(body.data))
        throw Object.assign(new Error('Invalid upload data'), { status: 400 });
      const bytes = Buffer.from(body.data, 'base64');
      if (bytes.length > MAX_FILE) throw Object.assign(new Error('File size limit exceeded'), { status: 413 });
      await runSftp(sftp => call(sftp, 'writeFile', remotePath, bytes));
      safeAudit('admin', 'sftp.upload', identity);
      return { ok: true, bytes: bytes.length };
    }
    if (action === 'download') {
      const result = await runSftp(async sftp => {
        const attrs = await call(sftp, 'stat', remotePath);
        if (attrs.size > MAX_FILE) throw Object.assign(new Error('File too large for browser transfer'), { status: 413 });
        const data = await call(sftp, 'readFile', remotePath);
        return { filename: path.posix.basename(remotePath), data: data.toString('base64'), bytes: data.length };
      });
      safeAudit('admin', 'sftp.download', identity);
      return result;
    }
    if (action === 'list') return runSftp(async sftp => {
      const values = await call(sftp, 'readdir', remotePath);
      return { path: remotePath, entries: values.map(entry => ({
        name: entry.filename,
        size: entry.attrs?.size || 0,
        mode: entry.attrs?.mode || 0,
        mtime: entry.attrs?.mtime || 0,
        is_dir: !!entry.attrs?.isDirectory?.()
      })).filter(e => e.name !== '.' && e.name !== '..') };
    });
    if (action === 'stat') return runSftp(async sftp => {
      const result = await call(sftp, 'stat', remotePath);
      return { path: remotePath, size: result.size, mode: result.mode,
        is_dir: !!result.isDirectory?.(), mtime: result.mtime };
    });
    if (action === 'rename') {
      const to = validateRemotePath(body.to);
      await runSftp(sftp => call(sftp, 'rename', remotePath, to));
    } else if (action === 'mkdir') {
      await runSftp(sftp => call(sftp, 'mkdir', remotePath));
    } else if (action === 'remove') {
      const isDir = body.is_dir === true;
      await runSftp(sftp => call(sftp, isDir ? 'rmdir' : 'unlink', remotePath));
    }
    safeAudit('admin', 'sftp.' + action, identity);
    return { ok: true };
  }
  async function shutdown() {
    shuttingDown=true;
    tickets.clear();
    for(const session of sessions.values()){
      try{session.ws.terminate();}catch{}
      try{session.conn?.end();}catch{}
    }
    sessions.clear();
    await new Promise(resolve=>{
      const timeout=setTimeout(resolve,1000);
      wss.close(()=>{clearTimeout(timeout);resolve();});
    });
  }
  return { handle, revokeSessions, revokeUserSessions, sessions, getTarget, shutdown };
}
module.exports = { installWebFeatures, validateRemotePath, parseKnownHostKeys };
