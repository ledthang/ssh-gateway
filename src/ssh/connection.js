'use strict';
const fs = require('node:fs'),
  path = require('node:path'),
  crypto = require('node:crypto');
const { Client } = require('ssh2');
const managed = require('./managed');
const vault = require('./key-vault');
const { snapshot } = require('./trust');
const terminalFailures = new Map([
  ['gateway', 'Gateway could not open this SSH connection.'],
  ['dns', 'Gateway could not resolve the host name.'],
  ['tcp', 'Gateway could not establish a TCP connection to the SSH endpoint.'],
  ['host_trust', 'Gateway could not verify the pinned SSH host key.'],
  ['authentication', 'SSH authentication failed.'],
  ['terminal_startup', 'SSH authenticated but the terminal could not start.'],
  ['terminal_io', 'The SSH terminal channel reported an error.'],
  ['unknown', 'SSH connection failed; the stage could not be determined.']
]);
function terminalFailureFrame(stage) {
  const key = terminalFailures.has(stage) ? stage : 'unknown';
  return { type: 'error', stage: key, message: terminalFailures.get(key) };
}
function sshFailureStage(error, trustRejected = false) {
  if (terminalFailures.has(error?.sshStage)) return error.sshStage;
  if (trustRejected) return 'host_trust';
  if (error?.level === 'client-authentication') return 'authentication';
  if (error?.level === 'client-socket') {
    if (['ENOTFOUND', 'EAI_AGAIN', 'EAI_FAIL'].includes(error.code)) return 'dns';
    if (
      ['ECONNREFUSED', 'ENETUNREACH', 'EHOSTUNREACH'].includes(error.code) ||
      (error.syscall === 'connect' && error.code === 'ETIMEDOUT')
    )
      return 'tcp';
  }
  return 'unknown';
}
const stagedError = (message, sshStage, status) =>
  Object.assign(Error(message), { sshStage, ...(status === undefined ? {} : { status }) });
function parseKnownHostKeys(file, host, port) {
  let trust;
  try {
    trust = snapshot(file, host, port);
    return trust.keys;
  } catch {
    return [];
  } finally {
    trust?.cleanup();
  }
}
function promiseSSH(identity, getTarget, knownHosts, DIR, signal) {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) return reject(stagedError('SSH access revoked', 'gateway', 403));
    const t = getTarget(identity);
    if (!t) return reject(stagedError('SSH identity or host disabled', 'gateway', 403));
    if (
      !/^[A-Za-z0-9][A-Za-z0-9.-]*$/.test(t.address) ||
      !/^[a-z_][a-z0-9_-]{0,31}$/.test(t.username) ||
      !path.isAbsolute(t.key_path)
    )
      return reject(stagedError('Invalid SSH identity', 'gateway'));
    const fallback = knownHosts;
    try {
      knownHosts = managed.knownHostsFor(DIR, t.key_path, fallback);
    } catch (e) {
      return reject(e);
    }
    if (!fs.existsSync(knownHosts)) return reject(stagedError('Pinned known_hosts is missing', 'host_trust'));
    let trust;
    try {
      trust = snapshot(knownHosts, t.address, t.port, { managedPort: knownHosts !== fallback });
    } catch {
      return reject(stagedError('Pinned SSH host trust is unavailable', 'host_trust'));
    }
    const { keys, algorithms } = trust;
    trust.cleanup();
    let key;
    try {
      key = vault.load(DIR, t.key_path);
    } catch {
      return reject(stagedError('Private key is unavailable', 'gateway'));
    }
    const conn = new Client();
    let settled = false,
      trustRejected = false;
    const fail = error => {
      if (!settled) {
        settled = true;
        signal?.removeEventListener('abort', abort);
        conn.end();
        reject(Object.assign(error, { sshStage: sshFailureStage(error, trustRejected) }));
      }
    };
    const abort = () => {
      fail(stagedError('SSH access revoked', 'gateway', 403));
      try {
        conn.destroy();
      } catch {}
    };
    signal?.addEventListener('abort', abort, { once: true });
    conn.once('error', fail);
    // A peer may close without emitting an error before authentication completes.
    // Settle the handshake so the caller releases its session/operation slot.
    conn.once('close', () => fail(new Error('SSH connection closed before ready')));
    conn.once('ready', () => {
      if (settled) return conn.end();
      settled = true;
      signal?.removeEventListener('abort', abort);
      conn.removeListener('error', fail);
      conn.on('error', () => conn.end());
      resolve({ conn, t });
    });
    try {
      conn.connect({
        host: t.address,
        port: t.port,
        username: t.username,
        privateKey: key,
        algorithms: { serverHostKey: algorithms },
        readyTimeout: 8000,
        keepaliveInterval: 10000,
        keepaliveCountMax: 2,
        hostVerifier: received => {
          const verified =
            Buffer.isBuffer(received) &&
            keys.some(k => {
              const pinned = Buffer.from(k, 'base64');
              return pinned.length === received.length && crypto.timingSafeEqual(pinned, received);
            });
          trustRejected = !verified;
          return verified;
        }
      });
    } catch (e) {
      fail(e);
    } finally {
      key.fill(0);
    }
  });
}

function prepareCommand(DIR, t, command) {
  const fallback = process.env.SSH_KNOWN_HOSTS || path.resolve(DIR, 'known_hosts');
  const known = managed.knownHostsFor(DIR, t.key_path, fallback);
  if (
    !fs.existsSync(known) ||
    !path.isAbsolute(t.key_path) ||
    !fs.existsSync(t.key_path) ||
    !/^[a-z_][a-z0-9_-]{0,31}$/.test(t.username) ||
    !/^[A-Za-z0-9][A-Za-z0-9.-]*$/.test(t.address)
  )
    return null;
  const trust = snapshot(known, t.address, t.port, { managedPort: known !== fallback });
  let runtime;
  try {
    runtime = vault.materialize(DIR, t.key_path);
  } catch (e) {
    trust.cleanup();
    throw e;
  }
  return {
    cleanup: () => {
      try {
        runtime.cleanup();
      } finally {
        trust.cleanup();
      }
    },
    args: [
      '-F',
      '/dev/null',
      '-o',
      'BatchMode=yes',
      '-o',
      'StrictHostKeyChecking=yes',
      '-o',
      'UserKnownHostsFile=' + trust.file,
      '-o',
      'HostKeyAlgorithms=' + trust.algorithms.join(','),
      '-o',
      'UpdateHostKeys=no',
      '-o',
      'GlobalKnownHostsFile=/dev/null',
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
      command
    ]
  };
}
module.exports = { promiseSSH, parseKnownHostKeys, prepareCommand, sshFailureStage, terminalFailureFrame };
