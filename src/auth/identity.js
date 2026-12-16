'use strict';
const { rollbackAndThrow } = require('../core/storage');
const { invalidateDiscordRecovery } = require('../approval/recovery');
const crypto = require('node:crypto');
const { actorName } = require('../core/principal');
const { revokeAgentRecords, revokeUserKeyRecords } = require('../access/revocation');
const N = Date.now,
  random = () => crypto.randomBytes(32).toString('base64url'),
  digest = s => crypto.createHash('sha256').update(s).digest('hex');
const csrfFor = token => digest('ssh-gateway/csrf/v2:' + token);
const ACCESS_BITS = Object.freeze({ 'ssh:connect': 1, 'sftp:read': 2, 'sftp:write': 4, 'mcp:call': 8 });
const SCOPES = [
  'web:read',
  'ssh:connect',
  'sftp:read',
  'sftp:write',
  'hosts:manage',
  'users:manage',
  'agents:manage',
  'mcp:call'
];
const fail = (msg, status = 400) => {
  const e = Error(msg);
  e.status = status;
  throw e;
};
function hashPassword(p) {
  if (typeof p !== 'string' || p.length < 12 || p.length > 1024) fail('Password must contain 12–1024 characters');
  const salt = crypto.randomBytes(16),
    key = crypto.scryptSync(p, salt, 64, { N: 16384, r: 8, p: 1 });
  return 'scrypt$' + salt.toString('hex') + '$' + key.toString('hex');
}
function verifyPassword(p, encoded) {
  if (typeof p !== 'string' || p.length > 1024) return false;
  const parts = (encoded || '').split('$');
  const salt = parts.length === 3 && /^[a-f0-9]{32}$/.test(parts[1]) ? Buffer.from(parts[1], 'hex') : Buffer.alloc(16);
  let expected = Buffer.alloc(64);
  if (parts.length === 3 && parts[0] === 'scrypt' && /^[a-f0-9]{128}$/.test(parts[2]))
    expected = Buffer.from(parts[2], 'hex');
  const actual = crypto.scryptSync(p, salt, 64, { N: 16384, r: 8, p: 1 });
  return crypto.timingSafeEqual(actual, expected) && !!encoded && parts.length === 3;
}
// Online password work uses libuv's worker pool, outside SQLite transactions.
const derive = (password, salt) =>
  new Promise((resolve, reject) => {
    crypto.scrypt(password, salt, 64, { N: 16384, r: 8, p: 1 }, (error, key) => (error ? reject(error) : resolve(key)));
  });
async function hashOnline(password) {
  if (typeof password !== 'string' || password.length < 12 || password.length > 1024)
    fail('Password must contain 12–1024 characters');
  const salt = crypto.randomBytes(16),
    key = await derive(password, salt);
  return 'scrypt$' + salt.toString('hex') + '$' + key.toString('hex');
}
async function verifyOnline(password, encoded) {
  if (typeof password !== 'string' || password.length > 1024) return false;
  const parts = (encoded || '').split('$');
  const valid =
    parts.length === 3 && parts[0] === 'scrypt' && /^[a-f0-9]{32}$/.test(parts[1]) && /^[a-f0-9]{128}$/.test(parts[2]);
  const actual = await derive(password, valid ? Buffer.from(parts[1], 'hex') : Buffer.alloc(16));
  return crypto.timingSafeEqual(actual, valid ? Buffer.from(parts[2], 'hex') : Buffer.alloc(64)) && valid;
}
function passwordBudget(max) {
  let active = 0;
  return async work => {
    if (active >= max) fail('Authentication work capacity reached; retry later', 429);
    active++;
    try {
      return await work();
    } finally {
      active--;
    }
  };
}
function install(
  db,
  log = console.log,
  revokeRunning = () => {},
  onAccessRemoved = () => {},
  dir = process.env.DATA_DIR || './data'
) {
  const get = (s, ...v) => db.prepare(s).get(...v),
    all = (s, ...v) => db.prepare(s).all(...v),
    run = (s, ...v) => db.prepare(s).run(...v);
  db.exec(
    [
      "CREATE TABLE IF NOT EXISTS web_users(id INTEGER PRIMARY KEY,username TEXT NOT NULL UNIQUE,password TEXT,kind TEXT NOT NULL CHECK(kind IN ('human','service')),role TEXT NOT NULL CHECK(role IN ('admin','operator')),enabled INTEGER NOT NULL DEFAULT 1,must_change INTEGER NOT NULL DEFAULT 0)",
      "CREATE TABLE IF NOT EXISTS web_groups(id INTEGER PRIMARY KEY,name TEXT NOT NULL UNIQUE,description TEXT DEFAULT '')",
      'CREATE TABLE IF NOT EXISTS web_members(user_id INTEGER NOT NULL REFERENCES web_users(id) ON DELETE CASCADE,group_id INTEGER NOT NULL REFERENCES web_groups(id) ON DELETE CASCADE,PRIMARY KEY(user_id,group_id))',
      'CREATE TABLE IF NOT EXISTS web_permissions(identity_id INTEGER NOT NULL REFERENCES identities(id) ON DELETE CASCADE,subject_type TEXT NOT NULL,subject_id INTEGER NOT NULL,capabilities INTEGER NOT NULL DEFAULT 15 CHECK(capabilities BETWEEN 0 AND 15),PRIMARY KEY(identity_id,subject_type,subject_id))',
      'CREATE TABLE IF NOT EXISTS web_sessions(hash TEXT PRIMARY KEY,user_id INTEGER NOT NULL REFERENCES web_users(id) ON DELETE CASCADE,csrf TEXT NOT NULL,expires INTEGER NOT NULL)',
      'CREATE TABLE IF NOT EXISTS web_mfa_sessions(session_hash TEXT PRIMARY KEY REFERENCES web_sessions(hash) ON DELETE CASCADE)',
      'CREATE TABLE IF NOT EXISTS web_keys(id INTEGER PRIMARY KEY,user_id INTEGER NOT NULL REFERENCES web_users(id) ON DELETE CASCADE,name TEXT NOT NULL,hash TEXT NOT NULL UNIQUE,scopes TEXT NOT NULL,expires INTEGER NOT NULL,revoked INTEGER DEFAULT 0,last_used INTEGER)',
      'CREATE TABLE IF NOT EXISTS web_attempts(username TEXT PRIMARY KEY,count INTEGER NOT NULL,since INTEGER NOT NULL)',
      'CREATE TABLE IF NOT EXISTS web_devices(hash TEXT PRIMARY KEY,username TEXT NOT NULL,count INTEGER NOT NULL DEFAULT 0,since INTEGER NOT NULL DEFAULT 0,expires INTEGER NOT NULL)',
      'CREATE INDEX IF NOT EXISTS web_devices_username ON web_devices(username,expires)'
    ].join(';') + ';'
  );
  // Older development data receives no new capability automatically.
  if (
    !db
      .prepare('PRAGMA table_info(web_permissions)')
      .all()
      .some(c => c.name === 'capabilities')
  ) {
    // All old assignments lose authority. Invalidate execution evidence in the
    // same transaction so later regrant cannot resurrect a lease or approval.
    db.exec('BEGIN IMMEDIATE');
    try {
      db.exec(
        "ALTER TABLE web_permissions ADD COLUMN capabilities INTEGER NOT NULL DEFAULT 0 CHECK(capabilities BETWEEN 0 AND 15); UPDATE leases SET revoked=1; DELETE FROM command_grants; UPDATE grants SET enabled=0,mode='denied' WHERE mode='standing'; UPDATE jobs SET result_revoked=1,status=CASE WHEN status IN ('pending','queued') THEN 'denied' ELSE status END;"
      );
      if (get("SELECT 1 FROM sqlite_master WHERE type='table' AND name='access_requests'"))
        db.exec("UPDATE access_requests SET status='revoked' WHERE status='pending'");
      db.exec('COMMIT');
    } catch (error) {
      rollbackAndThrow(db, error);
    }
  }
  if (
    !db
      .prepare('PRAGMA table_info(web_keys)')
      .all()
      .some(c => c.name === 'agent_id')
  )
    db.exec('ALTER TABLE web_keys ADD COLUMN agent_id INTEGER');
  // Unknown issuers deliberately have no row. Never infer them from the recipient.
  db.exec(`CREATE TABLE IF NOT EXISTS review_key_issuers(
  key_id INTEGER PRIMARY KEY REFERENCES web_keys(id) ON DELETE CASCADE,
  agent_id INTEGER NOT NULL UNIQUE REFERENCES agents(id) ON DELETE CASCADE,
  recipient_id INTEGER NOT NULL REFERENCES web_users(id) ON DELETE CASCADE,
  issuer_id INTEGER NOT NULL REFERENCES web_users(id) ON DELETE CASCADE
 )`);
  // Old read-only accounts are disabled; an administrator may explicitly
  // assign the User/Service account type and enable them. Never promote on boot.
  db.exec(
    "UPDATE web_users SET enabled=0 WHERE role='viewer'; DELETE FROM web_sessions WHERE user_id IN (SELECT id FROM web_users WHERE role='viewer'); UPDATE web_keys SET revoked=1 WHERE user_id IN (SELECT id FROM web_users WHERE role='viewer');"
  );
  if (!get('SELECT id FROM web_users LIMIT 1')) {
    const p = random().slice(0, 32);
    run(
      "INSERT INTO web_users(username,password,kind,role,enabled,must_change) VALUES('admin',?,'human','admin',1,1)",
      hashPassword(p)
    );
    log('==== SSH GATEWAY BOOTSTRAP (printed once) ====');
    log('Username: admin');
    log('Password: ' + p);
    log('Change this password immediately after login.');
    log('==============================================');
  }
  // Enrollment owns its transaction. Record the event before revoking keys
  // so an audit failure cannot commit a factor or destroy the recovery receipt.
  const mfa = require('./mfa').install(db, dir, id => {
      run(
        'INSERT INTO audit(ts,actor,action,target) VALUES(?,?,?,?)',
        N(),
        'user:' + id,
        'web.mfa.enrolled',
        String(id)
      );
      revokeOwnerKeys(id);
    }),
    requiredMfa = process.env.REQUIRE_ADMIN_MFA === 'true';
  const mfaRequired = id =>
    !!get('SELECT 1 FROM web_mfa_reenroll WHERE user_id=?', id) ||
    (requiredMfa &&
      !!get("SELECT 1 FROM web_users WHERE id=? AND kind='human' AND role='admin'", id) &&
      !mfa.enabled(id));
  const requireId = id => {
    if (!Number.isSafeInteger(id) || id < 1) fail('Invalid ID');
    return id;
  };
  const str = (v, name, max = 64) => {
    if (typeof v !== 'string' || !v.trim() || v.length > max) fail('Invalid ' + name);
    return v.trim();
  };
  const user = id => {
    const row = get('SELECT id,username,kind,role,enabled,must_change FROM web_users WHERE id=?', id);
    return row ? { ...row, mfa_enabled: mfa.enabled(id), mfa_required: mfaRequired(id) } : null;
  };
  // Usage is advisory, never part of the authentication decision.
  const touchKey = id => {
    try {
      const now = N();
      run('UPDATE web_keys SET last_used=? WHERE id=? AND (last_used IS NULL OR last_used<?)', now, id, now - 60000);
    } catch {
      /* Metadata is best effort. */
    }
  };
  const auth = (req, touch = true) => {
    const bearer = req.headers.authorization?.match(/^Bearer (sgk_[A-Za-z0-9_-]{20,})$/)?.[1];
    if (bearer) {
      const row = get(
        'SELECT k.id key_id,k.scopes,u.* FROM web_keys k JOIN web_users u ON u.id=k.user_id WHERE k.hash=? AND k.revoked=0 AND k.expires>? AND u.enabled=1',
        digest(bearer),
        N()
      );
      if (!row || mfaRequired(row.id)) return null;
      if (touch) touchKey(row.key_id);
      return { ...row, source: 'key', scopes: JSON.parse(row.scopes) };
    }
    const cookie = (req.headers.cookie || '').match(/(?:^|;\s*)sg_session=([A-Za-z0-9_-]{32,})/);
    if (!cookie) return null;
    const row = get(
      'SELECT u.*,s.csrf FROM web_sessions s JOIN web_users u ON u.id=s.user_id WHERE s.hash=? AND s.expires>? AND u.enabled=1',
      digest(cookie[1]),
      N()
    );
    return row ? { ...row, source: 'session', sessionHash: digest(cookie[1]), csrfToken: csrfFor(cookie[1]) } : null;
  };
  const scope = (actor, permission) => {
    if (!actor?.enabled) return false;
    if (actor.must_change) return permission === 'password:change';
    if (mfaRequired(actor.id)) return false;
    if (actor.source === 'key') {
      const eligible =
        actor.role === 'admin'
          ? SCOPES
          : actor.role === 'operator'
            ? ['web:read', 'ssh:connect', 'sftp:read', 'sftp:write', 'mcp:call']
            : ['web:read'];
      return actor.scopes.includes(permission) && eligible.includes(permission);
    }
    if (actor.kind !== 'human') return false;
    if (actor.role === 'admin') return true;
    if (actor.role === 'operator') return ['web:read', 'ssh:connect', 'sftp:read', 'sftp:write'].includes(permission);
    return permission === 'web:read';
  };
  const hasIdentityPermission = (uid, id, permission) => {
    const bit = permission === undefined ? 15 : ACCESS_BITS[permission];
    if (!bit || (!Object.hasOwn(ACCESS_BITS, permission) && permission !== undefined)) return false;
    return !!get(
      "SELECT 1 FROM web_permissions p WHERE p.identity_id=? AND (p.capabilities & ?)<>0 AND ((p.subject_type='user' AND p.subject_id=?) OR (p.subject_type='group' AND EXISTS(SELECT 1 FROM web_members m WHERE m.group_id=p.subject_id AND m.user_id=?))) LIMIT 1",
      id,
      bit,
      uid,
      uid
    );
  };
  const canIdentity = (actor, id, permission = 'ssh:connect') =>
    !!actor && scope(actor, permission) && hasIdentityPermission(actor.id, id, permission);
  const identityCapabilities = (actor, id) =>
    Object.keys(ACCESS_BITS).filter(permission => canIdentity(actor, id, permission));
  const visibleIdentity = (actor, id) => identityCapabilities(actor, id).length > 0;
  const liveHuman = actor =>
    !!actor &&
    actor.source === 'session' &&
    actor.kind === 'human' &&
    !actor.must_change &&
    !mfaRequired(actor.id) &&
    stillActive(actor);
  // Enrollment is not proof that this credential presented a second factor.
  const liveMfaHuman = actor =>
    liveHuman(actor) &&
    mfa.enabled(actor.id) &&
    !!get('SELECT 1 FROM web_mfa_sessions WHERE session_hash=?', actor.sessionHash);
  const hasOwnedHost = actor =>
    liveHuman(actor) &&
    !!get(
      'SELECT 1 FROM host_ownership o JOIN hosts h ON h.id=o.host_id WHERE o.owner_id=? AND h.archived=0 LIMIT 1',
      actor.id
    );
  const ownsHost = (actor, id) =>
    liveHuman(actor) &&
    Number.isSafeInteger(id) &&
    id > 0 &&
    !!get(
      'SELECT 1 FROM host_ownership o JOIN hosts h ON h.id=o.host_id WHERE o.host_id=? AND o.owner_id=? AND h.archived=0',
      id,
      actor.id
    );
  const ownsIdentity = (actor, id) =>
    liveHuman(actor) &&
    Number.isSafeInteger(id) &&
    id > 0 &&
    !!get(
      'SELECT 1 FROM identities i JOIN hosts h ON h.id=i.host_id JOIN host_ownership o ON o.host_id=h.id WHERE i.id=? AND i.archived=0 AND h.archived=0 AND o.owner_id=?',
      id,
      actor.id
    );
  const hostSettings = (actor, id) => {
    if (!ownsHost(actor, id)) fail('Host owner session required', 403);
    return {
      host: get(
        'SELECT h.id,h.name,h.address,h.port,h.enabled,h.suspended,h.folder,o.owner_id,u.username owner_name FROM hosts h JOIN host_ownership o ON o.host_id=h.id JOIN web_users u ON u.id=o.owner_id WHERE h.id=?',
        id
      ),
      identities: all(
        'SELECT i.id,i.host_id,i.username,i.enabled,m.status managed_status FROM identities i LEFT JOIN managed_ssh m ON m.identity_id=i.id WHERE i.host_id=? AND i.archived=0',
        id
      ),
      grants: all(
        'SELECT p.identity_id,p.subject_type,p.subject_id,p.capabilities FROM web_permissions p JOIN identities i ON i.id=p.identity_id WHERE i.host_id=? AND i.archived=0',
        id
      ),
      users: all('SELECT id,username,kind FROM web_users WHERE enabled=1 ORDER BY username'),
      groups: all('SELECT id,name FROM web_groups ORDER BY name')
    };
  };
  const csrf = (actor, req) =>
    actor?.source !== 'session' ||
    (typeof req.headers['x-csrf-token'] === 'string' && digest(req.headers['x-csrf-token']) === actor.csrf);
  const sameOrigin = req => {
    if (!req.headers.origin) return true;
    try {
      return new URL(req.headers.origin).host === req.headers.host;
    } catch {
      return false;
    }
  };
  const secure = process.env.WEB_SECURE_COOKIE === 'true';
  const sessionCookie = (v, clear) =>
    'sg_session=' +
    v +
    '; HttpOnly; SameSite=Strict; Path=/; ' +
    (secure ? 'Secure; ' : '') +
    (clear ? 'Max-Age=0; ' : '');
  const cookie = (res, v, clear) => res.setHeader('Set-Cookie', sessionCookie(v, clear));
  // A device that has signed in before keeps its own failure counter, so failures from
  // elsewhere cannot lock the account out of it.
  const DEVICE_TTL_MS = 30 * 86400000,
    MAX_DEVICES = 16;
  const deviceCookie = token =>
    'sg_device=' +
    token +
    '; HttpOnly; SameSite=Strict; Path=/api/auth/login; Max-Age=' +
    DEVICE_TTL_MS / 1000 +
    '; ' +
    (secure ? 'Secure; ' : '');
  const knownDevice = (req, name) => {
    const token = (req.headers.cookie || '').match(/(?:^|;\s*)sg_device=([A-Za-z0-9_-]{43})(?:;|$)/)?.[1];
    return token
      ? (get('SELECT * FROM web_devices WHERE hash=? AND username=? AND expires>?', digest(token), name, N()) ?? null)
      : null;
  };
  const lockedOut = attempts => attempts?.count >= 8 && attempts.since > N() - 900000;
  function issueDevice(name) {
    const token = random();
    run('INSERT INTO web_devices(hash,username,expires) VALUES(?,?,?)', digest(token), name, N() + DEVICE_TTL_MS);
    run(
      'DELETE FROM web_devices WHERE username=? AND hash NOT IN (SELECT hash FROM web_devices WHERE username=? ORDER BY expires DESC LIMIT ?)',
      name,
      name,
      MAX_DEVICES
    );
    return token;
  }
  const rateWindow = () => {
    let start = 0,
      count = 0;
    return () => {
      if (N() - start >= 60000) {
        start = N();
        count = 0;
      }
      if (++count > 120) fail('Too many authentication attempts', 429);
    };
  };
  const loginRate = rateWindow(),
    mfaStartRate = rateWindow(),
    mfaConfirmRate = rateWindow();
  // No waiting queue; public login cannot occupy the management password slot.
  const loginBudget = passwordBudget(2),
    managementBudget = passwordBudget(1);
  const login = (req, res, b, onSuccess = () => {}) =>
    loginBudget(async () => {
      loginRate();
      const name = str(b.username, 'username').toLowerCase();
      const failures = () => knownDevice(req, name) ?? get('SELECT * FROM web_attempts WHERE username=?', name);
      if (lockedOut(failures())) fail('Too many login attempts', 429);
      const row = get("SELECT * FROM web_users WHERE username=? AND kind='human' AND enabled=1", name);
      const verified = await verifyOnline(b.password, row?.password);
      const id = random(),
        sessionHash = digest(id),
        c = csrfFor(id),
        expires = N() + 12 * 3600000;
      let outcome,
        newDevice = null,
        invalidCredentials = false;
      db.exec('BEGIN IMMEDIATE');
      try {
        if (lockedOut(failures())) fail('Too many login attempts', 429);
        const current = get("SELECT * FROM web_users WHERE username=? AND kind='human' AND enabled=1", name);
        if (
          !verified ||
          !row ||
          !current ||
          current.id !== row.id ||
          current.password !== row.password ||
          current.role !== row.role ||
          current.must_change !== row.must_change
        ) {
          invalidCredentials = true;
          fail('Invalid username, password or authenticator code', 401);
        }
        const hasFactor = mfa.enabled(current.id);
        // This prompt carries no authority. The next request repeats every login check.
        if (hasFactor && b.prompt_mfa === true && b.otp === undefined) {
          db.exec('COMMIT');
          return { factor_required: true };
        }
        if (!mfa.verify(current.id, b.otp)) {
          invalidCredentials = true;
          fail('Invalid username, password or authenticator code', 401);
        }
        const device = knownDevice(req, name);
        if (device) run('UPDATE web_devices SET count=0 WHERE hash=?', device.hash);
        else {
          run('DELETE FROM web_attempts WHERE username=?', name);
          newDevice = issueDevice(name);
        }
        run('DELETE FROM web_sessions WHERE expires<=?', N());
        if (
          get('SELECT COUNT(*) n FROM web_sessions WHERE user_id=?', current.id).n >= 32 ||
          get('SELECT COUNT(*) n FROM web_sessions').n >= 2048
        )
          fail('Session capacity reached; sign out an existing session', 429);
        run(
          'INSERT INTO web_sessions(hash,user_id,csrf,expires) VALUES(?,?,?,?)',
          sessionHash,
          current.id,
          digest(c),
          expires
        );
        if (hasFactor) run('INSERT INTO web_mfa_sessions(session_hash) VALUES(?)', sessionHash);
        outcome = { user: user(current.id), csrf: c, expires };
        onSuccess(outcome);
        db.exec('COMMIT');
      } catch (error) {
        try {
          rollbackAndThrow(db, error);
        } catch (rolledBack) {
          const device = invalidCredentials && row && knownDevice(req, name);
          if (device)
            run(
              'UPDATE web_devices SET count=CASE WHEN since<? THEN 1 ELSE count+1 END,since=? WHERE hash=?',
              N() - 900000,
              N(),
              device.hash
            );
          else if (invalidCredentials && row)
            run(
              'INSERT INTO web_attempts(username,count,since) VALUES(?,1,?) ON CONFLICT(username) DO UPDATE SET count=CASE WHEN since<? THEN 1 ELSE count+1 END,since=excluded.since',
              name,
              N(),
              N() - 900000
            );
          throw rolledBack;
        }
      }
      res.setHeader('Set-Cookie', newDevice ? [sessionCookie(id), deviceCookie(newDevice)] : sessionCookie(id));
      return outcome;
    });
  const logout = (res, a) => {
    if (a.source === 'session') {
      run('DELETE FROM web_sessions WHERE hash=?', a.sessionHash);
      mfa.discardSession(a.sessionHash);
    }
    cookie(res, '', true);
    return { ok: true };
  };
  const rotateCsrf = a => {
    if (a.source !== 'session') fail('Browser session required', 403);
    const csrf = a.csrfToken;
    // Migrate legacy sessions once; concurrent tabs now share the same CSRF token.
    if (a.csrf !== digest(csrf)) run('UPDATE web_sessions SET csrf=? WHERE hash=?', digest(csrf), a.sessionHash);
    return { user: user(a.id), csrf };
  };
  const mustAdmin = a => {
    if (!scope(a, 'users:manage')) fail('Admin permission required', 403);
  };
  const humanAdmin = a => {
    if (a.source !== 'session' || a.kind !== 'human' || a.role !== 'admin' || !scope(a, 'users:manage'))
      fail('Human administrator session required', 403);
  };
  const changePassword = (a, b, prepared) => {
    if (a.source !== 'session' || a.kind !== 'human') fail('Human session required', 403);
    const current = get('SELECT password,must_change FROM web_users WHERE id=?', a.id);
    if (
      !current ||
      (prepared ? prepared.previous !== current.password : !verifyPassword(b.current_password, current.password))
    )
      fail('Current password incorrect', 403);
    if (
      current.must_change &&
      typeof b.new_password === 'string' &&
      Buffer.from(b.current_password).equals(Buffer.from(b.new_password))
    )
      fail('Choose a different password to complete account setup');
    run(
      'UPDATE web_users SET password=?,must_change=0 WHERE id=?',
      prepared ? prepared.hash : hashPassword(b.new_password),
      a.id
    );
    run('DELETE FROM web_sessions WHERE user_id=? AND hash<>?', a.id, a.sessionHash);
    return { ok: true };
  };
  function revokeAgent(agent) {
    revokeAgentRecords(db, agent);
    revokeRunning(agent);
  }
  function revokeOwnerKeys(id) {
    for (const agent of revokeUserKeyRecords(db, id)) revokeRunning(agent);
  }
  const mutate = (a, route, b, prepared) => {
    if (route === '/api/auth/password') return changePassword(a, b, prepared);
    if (route === '/api/auth/mfa/start' || route === '/api/auth/mfa/confirm') {
      if (a.source !== 'session' || a.kind !== 'human' || a.must_change || !stillActive(a))
        fail('Current human session required', 403);
      if (route.endsWith('/start')) {
        if (!prepared) mfaStartRate();
        if (
          prepared
            ? prepared.previous !== get('SELECT password FROM web_users WHERE id=?', a.id)?.password
            : !verifyPassword(b.password, get('SELECT password FROM web_users WHERE id=?', a.id)?.password)
        )
          fail('Current password incorrect', 403);
        return mfa.start(a);
      }
      mfaConfirmRate();
      return mfa.confirm(a, b.otp);
    }
    if (route === '/api/users') {
      mustAdmin(a);
      const name = str(b.username, 'username').toLowerCase(),
        kind = b.kind === 'service' ? 'service' : 'human',
        role = b.role || 'operator';
      if (
        !/^[a-z][a-z0-9_.-]{2,63}$/.test(name) ||
        !['admin', 'operator'].includes(role) ||
        (kind === 'service' && role === 'admin')
      )
        fail('Invalid user');
      if (role === 'admin') humanAdmin(a);
      const p = kind === 'human' ? (prepared ? prepared.password : random().slice(0, 32)) : null;
      const result = run(
        'INSERT INTO web_users(username,password,kind,role,must_change) VALUES(?,?,?,?,?)',
        name,
        p ? (prepared ? prepared.hash : hashPassword(p)) : null,
        kind,
        role,
        p ? 1 : 0
      );
      return { user: user(Number(result.lastInsertRowid)), password: p };
    }
    if (route === '/api/users/update') {
      mustAdmin(a);
      const id = requireId(b.id),
        u = user(id);
      if (!u) fail('User not found', 404);
      const role = b.role ?? u.role,
        enabled = b.enabled === undefined ? u.enabled : b.enabled ? 1 : 0;
      if (!['admin', 'operator'].includes(role) || (u.kind === 'service' && role === 'admin')) fail('Invalid role');
      if (role === 'admin' || u.role === 'admin') humanAdmin(a);
      if (id === a.id && (!enabled || role !== 'admin')) fail('Cannot disable yourself', 403);
      if (
        u.role === 'admin' &&
        (!enabled || role !== 'admin') &&
        get("SELECT COUNT(*) n FROM web_users WHERE role='admin' AND enabled=1").n <= 1
      )
        fail('Last administrator', 403);
      run('UPDATE web_users SET role=?,enabled=? WHERE id=?', role, enabled, id);
      run('DELETE FROM web_sessions WHERE user_id=?', id);
      if (role !== u.role || !enabled) revokeOwnerKeys(id);
      return user(id);
    }
    if (route === '/api/users/reset') {
      mustAdmin(a);
      const id = requireId(b.id),
        u = user(id);
      if (!u || u.kind !== 'human') fail('Human user not found', 404);
      if (u.role === 'admin') humanAdmin(a);
      if (prepared && prepared.previous !== get('SELECT password FROM web_users WHERE id=?', id)?.password)
        fail('Account changed; retry', 409);
      const password = prepared ? prepared.password : random().slice(0, 32);
      run(
        'UPDATE web_users SET password=?,must_change=1 WHERE id=?',
        prepared ? prepared.hash : hashPassword(password),
        id
      );
      invalidateDiscordRecovery(db, id);
      run('DELETE FROM web_sessions WHERE user_id=?', id);
      revokeOwnerKeys(id);
      return { username: u.username, password };
    }
    if (route === '/api/groups') {
      mustAdmin(a);
      const name = str(b.name, 'group name'),
        r = run(
          'INSERT INTO web_groups(name,description) VALUES(?,?)',
          name,
          String(b.description || '').slice(0, 256)
        );
      return { id: Number(r.lastInsertRowid), name };
    }
    if (route === '/api/groups/member') {
      mustAdmin(a);
      const uid = requireId(b.user_id),
        gid = requireId(b.group_id);
      if (!user(uid) || !get('SELECT id FROM web_groups WHERE id=?', gid)) fail('Unknown user or group', 404);
      if (b.enabled) run('INSERT OR IGNORE INTO web_members(user_id,group_id) VALUES(?,?)', uid, gid);
      else {
        run('DELETE FROM web_members WHERE user_id=? AND group_id=?', uid, gid);
        onAccessRemoved(uid, null, actorName(a));
      }
      return { ok: true };
    }
    if (route === '/api/users/grant' || route === '/internal/owner-share') {
      const identity = requireId(b.identity_id),
        sid = requireId(b.subject_id),
        type = b.subject_type;
      if (route === '/internal/owner-share') {
        if (!ownsIdentity(a, identity)) fail('Host owner session required', 403);
        if (
          b.enabled === true &&
          get('SELECT username FROM identities WHERE id=?', identity)?.username === 'root' &&
          !(type === 'user' && sid === a.id && Array.isArray(b.capabilities))
        )
          fail('Privileged sharing requires separate policy', 403);
      } else mustAdmin(a);
      if (!['user', 'group'].includes(type) || !get('SELECT id FROM identities WHERE id=? AND archived=0', identity))
        fail('Invalid grant');
      if (!get('SELECT id FROM ' + (type === 'user' ? 'web_users' : 'web_groups') + ' WHERE id=?', sid))
        fail('Unknown target', 404);
      if (typeof b.enabled !== 'boolean') fail('Grant enabled must be boolean');
      if (b.enabled) {
        // The existing all-access grant UI remains supported until Host Settings is replaced.
        const permissions = b.capabilities === undefined ? Object.keys(ACCESS_BITS) : b.capabilities;
        if (
          !Array.isArray(permissions) ||
          !permissions.length ||
          new Set(permissions).size !== permissions.length ||
          permissions.some(p => typeof p !== 'string' || !Object.hasOwn(ACCESS_BITS, p))
        )
          fail('Invalid SSH capabilities');
        const mask = permissions.reduce((value, p) => value | ACCESS_BITS[p], 0);
        run(
          'INSERT INTO web_permissions(identity_id,subject_type,subject_id,capabilities) VALUES(?,?,?,?) ON CONFLICT(identity_id,subject_type,subject_id) DO UPDATE SET capabilities=excluded.capabilities',
          identity,
          type,
          sid,
          mask
        );
      } else
        run('DELETE FROM web_permissions WHERE identity_id=? AND subject_type=? AND subject_id=?', identity, type, sid);
      // Replacing a grant can remove an individual capability even when the row remains.
      if (type === 'user') onAccessRemoved(sid, identity, actorName(a));
      else
        for (const member of all('SELECT user_id FROM web_members WHERE group_id=?', sid))
          onAccessRemoved(member.user_id, identity, actorName(a));
      return { ok: true };
    }
    if (route === '/api/keys/create') {
      if (mfaRequired(a.id)) fail('Authenticator enrollment required', 403);
      if (a.source === 'key' && !scope(a, 'users:manage'))
        fail('User session or explicit management key required', 403);
      if (a.must_change) fail('Change bootstrap password first', 403);
      const uid = b.user_id === undefined ? a.id : requireId(b.user_id);
      if (uid !== a.id) mustAdmin(a);
      const owner = user(uid);
      if (!owner?.enabled) fail('User disabled', 403);
      if (owner.role === 'admin') humanAdmin(a);
      const scopes = b.scopes;
      if (
        !Array.isArray(scopes) ||
        !scopes.length ||
        new Set(scopes).size !== scopes.length ||
        scopes.some(x => !SCOPES.includes(x))
      )
        fail('Invalid scopes');
      const eligible =
        owner.role === 'admin'
          ? SCOPES
          : owner.role === 'operator'
            ? ['web:read', 'ssh:connect', 'sftp:read', 'sftp:write', 'mcp:call']
            : ['web:read'];
      if (scopes.some(x => !eligible.includes(x))) fail('Scope exceeds user role', 403);
      const days = b.expires_days ?? 90;
      if (!Number.isInteger(days) || days < 1 || days > 365) fail('Invalid expiration');
      if (
        get('SELECT COUNT(*) n FROM web_keys WHERE user_id=?', uid).n >= 200 ||
        get('SELECT COUNT(*) n FROM web_keys').n >= 10000
      )
        fail('API key metadata capacity reached; contact the operator', 429);
      const name = str(b.name, 'key name'),
        token = 'sgk_' + random(),
        expires = N() + days * 86400000;
      const result = run(
        'INSERT INTO web_keys(user_id,name,hash,scopes,expires) VALUES(?,?,?,?,?)',
        uid,
        name,
        digest(token),
        JSON.stringify(scopes),
        expires
      );
      const keyId = Number(result.lastInsertRowid);
      let agentId = null;
      if (scopes.includes('mcp:call')) {
        const agent = run(
          'INSERT INTO agents(name,hash,enabled) VALUES(?,?,1)',
          'user-' + uid + '-key-' + keyId,
          digest(token)
        );
        agentId = Number(agent.lastInsertRowid);
        run('UPDATE web_keys SET agent_id=? WHERE id=?', agentId, keyId);
        if (liveHuman(a))
          run(
            'INSERT INTO review_key_issuers(key_id,agent_id,recipient_id,issuer_id) VALUES(?,?,?,?)',
            keyId,
            agentId,
            uid,
            a.id
          );
      }
      return { id: keyId, token, expires, agent_id: agentId };
    }
    if (route === '/api/keys/revoke') {
      if (a.must_change || mfaRequired(a.id)) fail('Complete account setup first', 403);
      if (a.source === 'key' && !scope(a, 'users:manage'))
        fail('User session or explicit management key required', 403);
      const id = requireId(b.id),
        k = get('SELECT user_id FROM web_keys WHERE id=?', id);
      if (!k) fail('Not found', 404);
      if (k.user_id !== a.id) mustAdmin(a);
      run('UPDATE web_keys SET revoked=1 WHERE id=?', id);
      const key = get('SELECT agent_id FROM web_keys WHERE id=?', id);
      if (key?.agent_id !== null && key?.agent_id !== undefined) revokeAgent(key.agent_id);
      return { ok: true };
    }
    fail('Unknown identity API endpoint', 404);
  };
  const api = (a, route, b, onMutation = () => {}, prepared) => {
    if (route.startsWith('/api/auth/mfa/')) return mutate(a, route, b, prepared);
    db.exec('BEGIN IMMEDIATE');
    try {
      const result = mutate(a, route, b, prepared);
      onMutation();
      db.exec('COMMIT');
      return result;
    } catch (e) {
      rollbackAndThrow(db, e);
    }
  };
  // HTTP must use this entry point; synchronous provisioning is for trusted
  // in-process fixtures, never remote requests.
  const apiHTTP = (a, route, b, onMutation = () => {}) => {
    const passwordChange = route === '/api/auth/password',
      mfaStart = route === '/api/auth/mfa/start';
    const createHuman = route === '/api/users' && b.kind !== 'service',
      reset = route === '/api/users/reset';
    if (route === '/api/users/grant' || route === '/api/hosts/share')
      return api(a, '/internal/owner-share', b, onMutation);
    if (!passwordChange && !mfaStart && !createHuman && !reset) return api(a, route, b, onMutation);
    return managementBudget(async () => {
      let prepared;
      if (passwordChange || mfaStart) {
        if (a.source !== 'session' || a.kind !== 'human' || !stillActive(a) || (mfaStart && a.must_change))
          fail('Current human session required', 403);
        if (mfaStart) mfaStartRate();
        const previous = get('SELECT password FROM web_users WHERE id=?', a.id)?.password;
        if (!(await verifyOnline(passwordChange ? b.current_password : b.password, previous)))
          fail('Current password incorrect', 403);
        prepared = { previous };
        if (passwordChange) prepared.hash = await hashOnline(b.new_password);
      } else {
        mustAdmin(a);
        if (createHuman && (b.role || 'operator') === 'admin') humanAdmin(a);
        if (reset) {
          const id = requireId(b.id),
            u = user(id);
          if (!u || u.kind !== 'human') fail('Human user not found', 404);
          if (u.role === 'admin') humanAdmin(a);
          prepared = { previous: get('SELECT password FROM web_users WHERE id=?', id)?.password };
        } else prepared = {};
        prepared.password = random().slice(0, 32);
        prepared.hash = await hashOnline(prepared.password);
      }
      if (!stillActive(a)) fail('Session or API key expired', 401);
      return api(a, route, b, onMutation, prepared);
    });
  };
  const read = (a, route) => {
    if (route === '/api/auth/me') return { user: user(a.id), source: a.source, scopes: a.scopes || null };
    if (route === '/api/users') {
      mustAdmin(a);
      return all('SELECT id,username,kind,role,enabled,must_change FROM web_users ORDER BY id');
    }
    if (route === '/api/groups') {
      mustAdmin(a);
      return all('SELECT * FROM web_groups ORDER BY name');
    }
    if (route === '/api/groups/members') {
      mustAdmin(a);
      return all('SELECT * FROM web_members');
    }
    if (route === '/api/users/grants') {
      mustAdmin(a);
      return all('SELECT * FROM web_permissions');
    }
    if (route === '/api/keys' || route.startsWith('/api/keys?')) {
      if (!scope(a, 'web:read')) fail('Permission denied', 403);
      const id = Number(new URL('http://localhost' + route).searchParams.get('user_id')) || a.id;
      if (id !== a.id) mustAdmin(a);
      return all(
        'SELECT id,user_id,name,scopes,expires,revoked,last_used,agent_id FROM web_keys WHERE user_id=?',
        id
      ).map(k => ({ ...k, scopes: JSON.parse(k.scopes) }));
    }
    fail('Unknown identity API endpoint', 404);
  };
  const stillActive = actor => {
    if (!actor) return false;
    const u = user(actor.id);
    if (!u?.enabled || u.role !== actor.role || u.kind !== actor.kind || u.must_change !== actor.must_change)
      return false;
    if (actor.source === 'session')
      return !!get(
        'SELECT hash FROM web_sessions WHERE hash=? AND user_id=? AND expires>?',
        actor.sessionHash,
        actor.id,
        N()
      );
    if (actor.source === 'key')
      return (
        !mfaRequired(actor.id) &&
        !!get(
          'SELECT id FROM web_keys WHERE id=? AND user_id=? AND revoked=0 AND expires>?',
          actor.key_id,
          actor.id,
          N()
        )
      );
    return false;
  };
  const enrollmentLive = (id, session) =>
    !!get(
      "SELECT 1 FROM web_sessions s JOIN web_users u ON u.id=s.user_id WHERE s.hash=? AND s.user_id=? AND s.expires>? AND u.enabled=1 AND u.must_change=0 AND u.kind='human'",
      session,
      id,
      N()
    );
  return {
    authenticate: auth,
    touchKey,
    scope,
    canIdentity,
    visibleIdentity,
    identityCapabilities,
    hasIdentityPermission,
    liveHuman,
    liveMfaHuman,
    hasOwnedHost,
    ownsHost,
    ownsIdentity,
    hostSettings,
    csrf,
    sameOrigin,
    login,
    logout,
    api,
    apiHTTP,
    read,
    user,
    stillActive,
    rotateCsrf,
    mfaRequired,
    start: () => mfa.startCleanup(enrollmentLive),
    shutdown: mfa.shutdown
  };
}
module.exports = { install, hashPassword, verifyPassword };
