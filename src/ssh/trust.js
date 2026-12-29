'use strict';
const fs = require('node:fs'),
  path = require('node:path'),
  os = require('node:os'),
  crypto = require('node:crypto');
const { spawnSync } = require('node:child_process');
const types = /^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(?:256|384|521))$/;
// ssh-keygen -F output depends only on the lookup and trust bytes, so a
// successful match is reused instead of blocking on a child process again.
const matches = new Map();
const MAX_CACHED_MATCHES = 64;
function matchKeys(copy, lookup, bytes) {
  const id = crypto.createHash('sha256').update(lookup).update('\0').update(bytes).digest('hex');
  const cached = matches.get(id);
  if (cached) return cached;
  fs.writeFileSync(copy, bytes, { mode: 0o600, flag: 'wx' });
  const result = spawnSync('/usr/bin/ssh-keygen', ['-F', lookup, '-f', copy], {
    encoding: 'utf8',
    timeout: 3000,
    maxBuffer: 128 * 1024
  });
  if (result.status !== 0 || result.stderr) throw Error('Host trust unavailable');
  const keys = [];
  for (const line of result.stdout.split(/\r?\n/)) {
    if (!line || line.startsWith('#')) continue;
    const [name, type, blob] = line.trim().split(/\s+/);
    // A matching marker or unsupported feature denies the whole destination.
    if (name.startsWith('@') || !types.test(type || '') || !/^[A-Za-z0-9+/]+={0,2}$/.test(blob || ''))
      throw Error('Unsupported or revoked host trust');
    const b = Buffer.from(blob, 'base64');
    if (
      b.length < 8 ||
      b.length > 8192 ||
      b.readUInt32BE(0) > b.length - 4 ||
      b.subarray(4, 4 + b.readUInt32BE(0)).toString() !== type
    )
      throw Error('Invalid host key');
    keys.push({ type, blob });
  }
  if (!keys.length) throw Error('No pinned host key');
  if (matches.size >= MAX_CACHED_MATCHES) matches.delete(matches.keys().next().value);
  matches.set(id, keys);
  return keys;
}
function snapshot(file, host, port, { managedPort = false } = {}) {
  if (!/^[A-Za-z0-9][A-Za-z0-9.-]*$/.test(host) || !Number.isInteger(port) || port < 1 || port > 65535)
    throw Error('Invalid SSH destination');
  const fd = fs.openSync(file, fs.constants.O_RDONLY | fs.constants.O_NONBLOCK | fs.constants.O_NOFOLLOW);
  let bytes;
  try {
    const stat = fs.fstatSync(fd);
    if (!stat.isFile() || stat.size > 1024 * 1024) throw Error('Invalid trust file');
    bytes = fs.readFileSync(fd);
    if (bytes.length > 1024 * 1024) throw Error('Trust file too large');
  } finally {
    fs.closeSync(fd);
  }
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sg-trust-')),
    copy = path.join(dir, 'known_hosts'),
    cleanup = () => fs.rmSync(dir, { recursive: true, force: true });
  try {
    const lookup = port === 22 ? host : '[' + host + ']:' + port;
    if (managedPort) {
      // Managed credentials own one literal pin. Reuse only the exact same
      // address and server key. Rewrite the disposable snapshot, not the pin.
      const parts = bytes.toString('utf8').trim().split(/\s+/);
      const [name, type, blob] = parts,
        old = /^\[([A-Za-z0-9][A-Za-z0-9.-]*)\]:([1-9]\d{0,4})$/.exec(name);
      if (
        parts.length !== 3 ||
        !types.test(type || '') ||
        (name !== host && (!old || old[1] !== host || Number(old[2]) > 65535))
      )
        throw Error('Invalid managed host trust');
      bytes = Buffer.from(lookup + ' ' + type + ' ' + blob + '\n');
    }
    const keys = matchKeys(copy, lookup, bytes),
      algorithms = new Set();
    for (const { type } of keys) {
      if (type === 'ssh-rsa') {
        algorithms.add('rsa-sha2-512');
        algorithms.add('rsa-sha2-256');
      } else algorithms.add(type);
    }
    fs.writeFileSync(copy, keys.map(k => lookup + ' ' + k.type + ' ' + k.blob).join('\n') + '\n', { mode: 0o600 });
    return { file: copy, keys: keys.map(k => k.blob), algorithms: [...algorithms], cleanup };
  } catch (e) {
    cleanup();
    throw e;
  }
}
module.exports = { snapshot };
