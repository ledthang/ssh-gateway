'use strict';
const { rollbackAndThrow } = require('../core/storage');
const fs = require('node:fs'),
  path = require('node:path'),
  crypto = require('node:crypto');
const { execFile } = require('node:child_process');
const vault = require('./key-vault');
const { snapshot } = require('./trust');
const { installRetirements } = require('./key-retirements');
const { promisify } = require('node:util');
const runFile = promisify(execFile);
const fail = (message, status = 400) => {
  throw Object.assign(Error(message), { status });
};
const fingerprint = blob =>
  'SHA256:' + crypto.createHash('sha256').update(Buffer.from(blob, 'base64')).digest('base64').replace(/=+$/, '');
const keyIdOK = id =>
  typeof id === 'string' && /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(id);
function rootFor(dir) {
  return path.resolve(dir, 'keys');
}
function knownHostsFor(dir, keyPath, fallback) {
  const root = rootFor(dir),
    absolute = path.resolve(keyPath);
  if (!absolute.startsWith(root + path.sep)) return fallback;
  const rel = path.relative(root, absolute).split(path.sep);
  if (rel.length !== 2 || !keyIdOK(rel[0]) || rel[1] !== 'id_ed25519') fail('Invalid managed key location', 500);
  return path.join(root, rel[0], 'known_hosts');
}
function install({
  db,
  DIR,
  one,
  many,
  exec,
  audit,
  webAuth,
  revokeIdentity,
  runCommand = runFile,
  runKeygen = runFile,
  removeRetiredPrivate
}) {
  const root = rootFor(DIR);
  fs.mkdirSync(root, { recursive: true, mode: 0o700 });
  if (fs.lstatSync(root).isSymbolicLink()) throw Error('Managed key directory cannot be a symlink');
  fs.chmodSync(root, 0o700);
  vault.initialize(DIR);
  db.exec(
    "CREATE TABLE IF NOT EXISTS managed_ssh(identity_id INTEGER PRIMARY KEY REFERENCES identities(id),active_key TEXT NOT NULL,pending_key TEXT,status TEXT NOT NULL DEFAULT 'draft',verified INTEGER NOT NULL DEFAULT 0)"
  );
  require('../services/enrollment').ensureEnrollmentSchema(db);
  const locks = new Map();
  const MAX_KEY_GENERATIONS = 2;
  let generating = 0;
  function folder(id) {
    if (!keyIdOK(id)) fail('Invalid key reference', 500);
    return path.join(root, id);
  }
  const privatePath = id => path.join(folder(id), 'id_ed25519');
  const knownPath = id => path.join(folder(id), 'known_hosts');
  const publicKey = id => fs.readFileSync(privatePath(id) + '.pub', 'utf8').trim();
  async function generate() {
    if (generating >= MAX_KEY_GENERATIONS) fail('SSH key generation is busy; retry shortly', 409);
    generating++;
    const id = crypto.randomUUID(),
      dir = folder(id);
    try {
      fs.mkdirSync(dir, { mode: 0o700 });
      try {
        await vault.generate(DIR, id, privatePath(id), runKeygen);
        return id;
      } catch {
        fs.rmSync(dir, { recursive: true, force: true });
        fail('SSH key generation failed', 500);
      }
    } finally {
      generating--;
    }
  }
  const retirements = installRetirements({
    db,
    one,
    many,
    exec,
    audit,
    webAuth,
    privatePath,
    transaction,
    removeRetiredPrivate
  });
  function policy(host) {
    return one('SELECT * FROM enrollment_policy WHERE host_id=?', host);
  }
  function pinned(id) {
    const parts = fs.readFileSync(knownPath(id), 'utf8').trim().split(/\s+/);
    if (parts.length !== 3) fail('Invalid pinned key', 409);
    return { destination: parts[0], type: parts[1], fingerprint: fingerprint(parts[2]) };
  }
  function hasPinnedKey(value, exclude = 0) {
    return many(
      'SELECT m.active_key FROM managed_ssh m JOIN identities i ON i.id=m.identity_id WHERE i.archived=0 AND i.host_id<>?',
      exclude
    ).some(r => fs.existsSync(knownPath(r.active_key)) && pinned(r.active_key).fingerprint === value);
  }
  function checkPolicy(t, key) {
    const rule = policy(t.host_id);
    if (!rule) return;
    if (t.suspended || rule.address !== t.address || rule.port !== t.port || rule.username !== t.username)
      fail('Destination not approved', 403);
    if (key) {
      const trust = pinned(key);
      if (trust.type !== 'ssh-ed25519' || trust.destination !== lookup(t) || trust.fingerprint !== rule.fingerprint)
        fail('Pinned key differs from enrollment policy', 403);
    }
  }
  function canConnect(id) {
    const item = one('SELECT i.host_id,i.key_path FROM identities i WHERE i.id=? AND i.archived=0', id);
    if (!item) return false;
    if (!policy(item.host_id)) return true;
    try {
      const t = state(id);
      checkPolicy(t, t.active_key);
      return t.status === 'active' && item.key_path === privatePath(t.active_key);
    } catch {
      return false;
    }
  }
  function state(id) {
    const t = one(
      'SELECT i.id,i.host_id,i.username,i.enabled,h.enabled host_enabled,h.suspended,h.address,h.port,m.active_key,m.pending_key,m.status,m.verified FROM managed_ssh m JOIN identities i ON i.id=m.identity_id JOIN hosts h ON h.id=i.host_id WHERE i.id=? AND i.archived=0 AND h.archived=0',
      id
    );
    if (!t) fail('Managed account not found', 404);
    return t;
  }
  function assertUnchanged(t, verified = t.verified) {
    if (locks.get(t.id)?.invalidated) fail('SSH setup cancelled by an account or host disable; refresh and retry', 409);
    const current = state(t.id);
    for (const field of [
      'host_id',
      'username',
      'enabled',
      'host_enabled',
      'suspended',
      'address',
      'port',
      'active_key',
      'pending_key',
      'status'
    ])
      if (current[field] !== t[field]) fail('SSH account or host changed during setup; refresh and retry', 409);
    if (current.verified !== verified) fail('SSH verification changed during setup; refresh and retry', 409);
  }
  function beforeToggle(id, enabled) {
    const operation = locks.get(id);
    if (!operation) return;
    if (enabled) fail('An SSH setup operation is in progress; retry shortly', 409);
    // Emergency disable must not wait on a remote handshake. Even a no-op disable
    // invalidates the in-flight setup intent, preventing delayed reactivation.
    operation.invalidated = true;
  }
  function lookup(t) {
    return t.port === 22 ? t.address : '[' + t.address + ']:' + t.port;
  }
  function keyDetails(t) {
    const id = t.pending_key || t.active_key,
      pub = publicKey(id);
    // Public key is generated locally, never interpolated from a request.
    const q = "'" + pub + "'";
    return {
      id: t.id,
      username: t.username,
      address: t.address,
      port: t.port,
      status: t.status,
      rotating: !!t.pending_key,
      public_key: pub,
      pinned: fs.existsSync(knownPath(id)),
      pinned_fingerprint: fs.existsSync(knownPath(id))
        ? fingerprint(fs.readFileSync(knownPath(id), 'utf8').trim().split(/\s+/)[2])
        : null,
      verified: !!t.verified && Date.now() - t.verified <= 600000,
      install_command:
        '(\n  umask 077\n  key=' +
        q +
        '\n  mkdir -p ~/.ssh && chmod 700 ~/.ssh && touch ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys && { grep -qxF -- "$key" ~/.ssh/authorized_keys || printf \'%s\\n\' "$key" >> ~/.ssh/authorized_keys; }\n)'
    };
  }
  function ensureActor(actor, hostId) {
    if (!webAuth.ownsHost(actor, hostId)) fail('Active host owner browser session required', 403);
  }
  function ensureLegacyPath(p) {
    const resolved = path.resolve(p);
    let real = resolved;
    try {
      real = fs.realpathSync(resolved);
    } catch {}
    if (
      [resolved, real].some(
        v => v === root || v.startsWith(root + path.sep) || v === '/dev/shm' || v.startsWith('/dev/shm/')
      )
    )
      fail('Managed keys cannot be registered as mounted keys');
  }
  async function scan(t) {
    checkPolicy(t);
    if (!/^[A-Za-z0-9][A-Za-z0-9.-]*$/.test(t.address) || !Number.isInteger(t.port) || t.port < 1 || t.port > 65535)
      fail('Invalid host');
    let out;
    try {
      out = (
        await runCommand(
          '/usr/bin/ssh-keyscan',
          ['-T', '5', '-p', String(t.port), '-t', 'ed25519,ecdsa,rsa', t.address],
          { timeout: 12000, maxBuffer: 65536 }
        )
      ).stdout;
    } catch {
      fail('Cannot read host keys. Check host address, SSH port and network access.', 422);
    }
    const rows = [];
    for (const line of out.split(/\r?\n/)) {
      if (!line || line.startsWith('#')) continue;
      const [, type, blob] = line.trim().split(/\s+/);
      if (
        !/^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(?:256|384|521))$/.test(type || '') ||
        !/^[A-Za-z0-9+/]+={0,2}$/.test(blob || '')
      )
        continue;
      const bytes = Buffer.from(blob, 'base64');
      if (bytes.length < 8 || bytes.length > 8192) continue;
      const n = bytes.readUInt32BE(0);
      if (n > bytes.length - 4 || bytes.subarray(4, 4 + n).toString() !== type) continue;
      rows.push({ type, blob, fingerprint: fingerprint(blob) });
    }
    if (!rows.length) fail('No supported host keys returned', 422);
    const rule = policy(t.host_id);
    if (rule && !rows.some(row => row.type === 'ssh-ed25519' && row.fingerprint === rule.fingerprint))
      fail('Server does not match the approved Ed25519 fingerprint', 422);
    if (rule && rows.some(row => hasPinnedKey(row.fingerprint, t.host_id))) fail('Server key already registered', 409);
    for (const row of rows)
      if (
        one(
          'SELECT 1 FROM enrollment_policy WHERE fingerprint=? AND (host_id IS NULL OR host_id<>?)',
          row.fingerprint,
          t.host_id
        )
      )
        fail('Destination reserved for another enrollment', 409);
    return rows;
  }
  async function test(t, id) {
    if (!fs.existsSync(knownPath(id))) fail('Verify the host fingerprint first', 409);
    checkPolicy(t, id);
    if (!fs.existsSync(privatePath(id))) fail('Managed private key is unavailable', 409);
    let runtime, trust;
    try {
      trust = snapshot(knownPath(id), t.address, t.port, { managedPort: !policy(t.host_id) });
      runtime = vault.materialize(DIR, privatePath(id));
      await runCommand(
        '/usr/bin/ssh',
        [
          '-F',
          '/dev/null',
          '-o',
          'BatchMode=yes',
          '-o',
          'StrictHostKeyChecking=yes',
          '-o',
          'GlobalKnownHostsFile=/dev/null',
          '-o',
          'UserKnownHostsFile=' + trust.file,
          '-o',
          'HostKeyAlgorithms=' + trust.algorithms.join(','),
          '-o',
          'UpdateHostKeys=no',
          '-o',
          'IdentitiesOnly=yes',
          '-o',
          'PasswordAuthentication=no',
          '-o',
          'KbdInteractiveAuthentication=no',
          '-o',
          'IdentityAgent=none',
          '-o',
          'ConnectTimeout=8',
          '-i',
          runtime.file,
          '-p',
          String(t.port),
          '--',
          t.username + '@' + t.address,
          'true'
        ],
        { timeout: 15000, maxBuffer: 65536, env: { PATH: '/usr/bin:/bin', HOME: path.resolve(DIR) } }
      );
    } catch (e) {
      const msg = String(e.stderr || '');
      if (/HOST IDENTIFICATION HAS CHANGED|Host key verification failed|No .* host key is known/i.test(msg))
        fail('Host key verification failed; do not bypass the pin.', 422);
      if (/Permission denied/i.test(msg))
        fail('SSH authentication failed. Install the public key for the selected SSH user and retry.', 422);
      fail('SSH test failed. Check connectivity, sshd configuration and remote account access.', 422);
    } finally {
      runtime?.cleanup();
      trust?.cleanup();
    }
  }
  function transaction(fn) {
    db.exec('BEGIN IMMEDIATE');
    try {
      const v = fn();
      db.exec('COMMIT');
      return v;
    } catch (e) {
      rollbackAndThrow(db, e);
    }
  }
  function assertEnable(id) {
    const r = one('SELECT status FROM managed_ssh WHERE identity_id=?', id);
    if (r && r.status !== 'active') fail('Complete managed SSH setup before enabling this account', 409);
  }
  function metadata() {
    return many(
      'SELECT m.identity_id,m.status,m.pending_key IS NOT NULL AS rotating FROM managed_ssh m JOIN identities i ON i.id=m.identity_id WHERE i.archived=0'
    );
  }
  async function handle(route, data, actor) {
    if (!webAuth.liveHuman(actor)) fail('Active host owner browser session required', 403);
    const action = route.slice('/api/managed-ssh/'.length);
    if (action === 'ack-retirement' || action === 'retry-retirement') return retirements.handle(action, data, actor);
    if (action === 'generate') {
      const readHost = id => one('SELECT id,address,port,suspended,enabled FROM hosts WHERE id=? AND archived=0', id);
      const host = readHost(Number(data.host_id));
      if (!host || !webAuth.ownsHost(actor, host.id)) fail('Active host owner browser session required', 403);
      checkPolicy({ ...host, host_id: host.id, username: data.username });
      if (typeof data.username !== 'string' || !/^[a-z_][a-z0-9_-]{0,31}$/.test(data.username))
        fail('Choose a host and a valid SSH username');
      if (one('SELECT id FROM identities WHERE host_id=? AND username=?', host.id, data.username))
        fail('SSH account already exists; open its setup or rotation action', 409);
      const username = data.username,
        key = await generate();
      let id;
      try {
        ensureActor(actor, host.id);
        const current = readHost(host.id);
        if (!current || ['address', 'port', 'suspended', 'enabled'].some(field => current[field] !== host[field]))
          fail('Host changed during key generation; refresh and retry', 409);
        checkPolicy({ ...current, host_id: host.id, username });
        if (one('SELECT id FROM identities WHERE host_id=? AND username=?', host.id, username))
          fail('SSH account already exists; open its setup or rotation action', 409);
        id = transaction(() => {
          const id = Number(
            exec(
              'INSERT INTO identities(host_id,username,key_path,enabled) VALUES(?,?,?,0)',
              host.id,
              username,
              privatePath(key)
            ).lastInsertRowid
          );
          exec('INSERT INTO managed_ssh(identity_id,active_key) VALUES(?,?)', id, key);
          audit('user:' + actor.id, 'ssh.key.generate', id);
          return id;
        });
      } catch (e) {
        fs.rmSync(folder(key), { recursive: true, force: true });
        throw e;
      }
      return keyDetails(state(id));
    }
    const id = data.id;
    if (!Number.isSafeInteger(id) || id < 1) fail('Invalid account');
    if (!webAuth.ownsIdentity(actor, id)) fail('Active host owner browser session required', 403);
    if (locks.has(id) || locks.size >= 4) fail('An SSH setup operation is in progress; retry shortly', 409);
    locks.set(id, { invalidated: false });
    try {
      let t = state(id),
        key = t.pending_key || t.active_key;
      if (action === 'details') return keyDetails(t);
      if (action === 'rotate') {
        checkPolicy(t, t.active_key);
        if (t.status !== 'active' || t.pending_key) fail('Account must be active with no pending rotation', 409);
        key = await generate();
        try {
          ensureActor(actor, t.host_id);
          assertUnchanged(t);
          checkPolicy(t, t.active_key);
          fs.copyFileSync(knownPath(t.active_key), knownPath(key), fs.constants.COPYFILE_EXCL);
          fs.chmodSync(knownPath(key), 0o600);
          transaction(() => {
            exec('UPDATE managed_ssh SET pending_key=?,verified=0 WHERE identity_id=?', key, id);
            audit('user:' + actor.id, 'ssh.key.rotate.begin', id);
          });
        } catch (e) {
          fs.rmSync(folder(key), { recursive: true, force: true });
          throw e;
        }
        return keyDetails(state(id));
      }
      if (action === 'revoke') {
        if (t.status === 'revoked') fail('Account already revoked', 409);
        const old = publicKey(t.active_key),
          pending = t.pending_key ? publicKey(t.pending_key) : null;
        const receipts = transaction(() => {
          const rows = [retirements.record(t, t.active_key, old, 'revoked', actor)];
          if (t.pending_key) rows.push(retirements.record(t, t.pending_key, pending, 'revoked', actor));
          exec('UPDATE identities SET enabled=0 WHERE id=?', id);
          exec("UPDATE managed_ssh SET status='revoked',verified=0,pending_key=NULL WHERE identity_id=?", id);
          revokeIdentity(id, 'user:' + actor.id);
          audit('user:' + actor.id, 'ssh.key.revoke', id);
          return rows;
        });
        for (const receipt of receipts) retirements.cleanup(receipt);
        return { public_key: old, pending_public_key: pending };
      }
      if (action === 'cancel-rotation') {
        if (!t.pending_key) fail('No pending rotation', 409);
        const old = publicKey(t.pending_key);
        const receipt = transaction(() => {
          const row = retirements.record(t, t.pending_key, old, 'cancelled', actor);
          exec('UPDATE managed_ssh SET pending_key=NULL,verified=0 WHERE identity_id=?', id);
          audit('user:' + actor.id, 'ssh.key.rotate.cancel', id);
          return row;
        });
        retirements.cleanup(receipt);
        return { public_key: old };
      }
      if (action === 'regenerate') {
        if (t.status !== 'revoked') fail('Only revoked accounts can be regenerated', 409);
        key = await generate();
        try {
          ensureActor(actor, t.host_id);
          assertUnchanged(t);
          transaction(() => {
            exec('UPDATE identities SET key_path=?,enabled=0 WHERE id=?', privatePath(key), id);
            exec(
              "UPDATE managed_ssh SET active_key=?,pending_key=NULL,status='draft',verified=0 WHERE identity_id=?",
              key,
              id
            );
            audit('user:' + actor.id, 'ssh.key.regenerate', id);
          });
        } catch (e) {
          fs.rmSync(folder(key), { recursive: true, force: true });
          throw e;
        }
        return keyDetails(state(id));
      }
      if (t.status === 'revoked') fail('Account has been revoked', 409);
      if (t.status === 'active' && !t.pending_key)
        fail('Account already active; start rotation to change its key', 409);
      if (action === 'scan') {
        const rows = await scan(t);
        ensureActor(actor, t.host_id);
        assertUnchanged(t);
        return { keys: rows.map(({ type, fingerprint }) => ({ type, fingerprint })) };
      }
      if (action === 'pin') {
        if (fs.existsSync(knownPath(key))) fail('Host key is already pinned. Rotation cannot change host trust.', 409);
        const rule = policy(t.host_id);
        if (rule && rule.fingerprint !== data.fingerprint) fail('Fingerprint differs from approved destination', 403);
        if (typeof data.fingerprint !== 'string' || !/^SHA256:[A-Za-z0-9+/]{43}$/.test(data.fingerprint))
          fail('Enter a verified SHA256 fingerprint');
        const rows = await scan(t);
        ensureActor(actor, t.host_id);
        assertUnchanged(t);
        const match = rows.find(r => r.fingerprint === data.fingerprint);
        if (!match)
          fail('Fingerprint does not match the host. Verify it through your existing trusted SSH session.', 422);
        fs.writeFileSync(knownPath(key), lookup(t) + ' ' + match.type + ' ' + match.blob + '\n', {
          mode: 0o600,
          flag: 'wx'
        });
        try {
          audit('user:' + actor.id, 'ssh.host.pin', id);
        } catch (error) {
          fs.rmSync(knownPath(key), { force: true });
          throw error;
        }
        return keyDetails(state(id));
      }
      if (action === 'test' || action === 'activate') {
        if (action === 'activate' && t.suspended) fail('Host suspended by administrator', 403);
        if (action === 'activate' && (!t.verified || Date.now() - t.verified > 600000))
          fail('Run a successful connection test first', 409);
        exec('UPDATE managed_ssh SET verified=0 WHERE identity_id=?', id);
        await test(t, key);
        ensureActor(actor, t.host_id);
        assertUnchanged(t, 0);
        if (action === 'test') {
          transaction(() => {
            exec('UPDATE managed_ssh SET verified=? WHERE identity_id=?', Date.now(), id);
            audit('user:' + actor.id, 'ssh.key.test', id);
          });
          return keyDetails(state(id));
        }
        const rotating = !!t.pending_key,
          old = rotating ? publicKey(t.active_key) : null;
        if (!rotating && !t.host_enabled && data.enable_host !== true)
          fail('Confirm enabling the host before activating its account', 409);
        const receipt = transaction(() => {
          const row = rotating ? retirements.record(t, t.active_key, old, 'rotated', actor) : null;
          if (!rotating && data.enable_host === true) exec('UPDATE hosts SET enabled=1 WHERE id=?', t.host_id);
          exec('UPDATE identities SET key_path=?,enabled=? WHERE id=?', privatePath(key), rotating ? t.enabled : 1, id);
          exec(
            "UPDATE managed_ssh SET active_key=?,pending_key=NULL,status='active',verified=? WHERE identity_id=?",
            key,
            Date.now(),
            id
          );
          if (rotating) revokeIdentity(id, 'user:' + actor.id);
          audit('user:' + actor.id, rotating ? 'ssh.key.rotate.finish' : 'ssh.key.activate', id);
          return row;
        });
        if (receipt) retirements.cleanup(receipt);
        return { id, active: true, retired_public_key: old };
      }
      fail('Unknown managed SSH action', 404);
    } finally {
      locks.delete(id);
    }
  }
  return {
    handle,
    assertEnable,
    beforeToggle,
    metadata,
    ensureLegacyPath,
    canConnect,
    hasPinnedKey,
    retirementReceipts: retirements.list
  };
}
module.exports = { install, knownHostsFor };
