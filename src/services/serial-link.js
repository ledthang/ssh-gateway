'use strict';

const net = require('node:net');
const { isAbsolute } = require('node:path');
const { isSerialEnrollment } = require('./serial-access');

const MAX_QUEUE = 16 * 1024,
  MAX_READ = 64 * 1024,
  MAX_STATUS = 12,
  AUTH_CHECK_MS = 250,
  HANDSHAKE_MS = 2000;
const PORT = /^[a-z0-9][a-z0-9_-]{0,31}$/;
const readyRates = new Map([9600, 19200, 38400, 57600, 115200].map(baud => ['READY ' + baud, baud]));
const statuses = new Map([
  ['BUSY', 'busy'],
  ['OFFLINE', 'adapter-offline'],
  ['INVALID', 'protocol-error']
]);

// socketPath and portId come from trusted deployment configuration. This
// transport has no browser or MCP entry point and never reconnects itself.
function openSerialLink({
  socketPath,
  portId,
  enrollment,
  authorized,
  onOutput,
  onClose = () => {},
  connect = options => net.createConnection(options),
  handshakeMs = HANDSHAKE_MS
}) {
  if (
    typeof socketPath !== 'string' ||
    !isAbsolute(socketPath) ||
    Buffer.byteLength(socketPath) > 100 ||
    socketPath.includes('\0') ||
    typeof portId !== 'string' ||
    portId !== portId.trim() ||
    !PORT.test(portId) ||
    !isSerialEnrollment(enrollment) ||
    typeof authorized !== 'function' ||
    typeof onOutput !== 'function'
  ) {
    throw TypeError('Invalid serial link configuration');
  }
  let socket,
    opened = false,
    closed = false,
    outputEnabled = false,
    timer,
    monitor,
    resolve,
    reject,
    status = Buffer.alloc(0);
  const ready = new Promise((ok, fail) => {
    resolve = ok;
    reject = fail;
  });

  function finish(code) {
    if (closed) return;
    closed = true;
    clearTimeout(timer);
    clearInterval(monitor);
    // Keep the error sink installed until close. A stream may emit an
    // asynchronous error after destroy() and nobody else owns this socket.
    socket?.destroy();
    if (opened) onClose(code);
    else reject(Object.assign(Error('Serial link was not opened'), { code }));
  }

  function access() {
    if (closed) return false;
    try {
      if (authorized() === true) return true;
    } catch {
      /* Authorization read failed. */
    }
    finish('revoked');
    return false;
  }

  function data(chunk) {
    if (!access()) return;
    if (!Buffer.isBuffer(chunk) || chunk.length > MAX_READ) {
      finish('protocol-error');
      return;
    }
    if (!opened) {
      const newline = chunk.indexOf(10);
      const end = newline === -1 ? chunk.length : newline;
      if (status.length + end > MAX_STATUS) {
        finish('protocol-error');
        return;
      }
      status = Buffer.concat([status, chunk.subarray(0, end)]);
      if (newline === -1) return;
      const line = status.toString('latin1');
      status = Buffer.alloc(0);
      const baud = readyRates.get(line);
      // An older local worker reports readiness but cannot attest its profile.
      if (line !== 'READY' && baud === undefined) {
        finish(statuses.get(line) || 'protocol-error');
        return;
      }
      // Do not publish raw output until the caller is ready. Bytes following
      // READY belong to the console, including binary and embedded newlines.
      socket.pause();
      if (newline + 1 < chunk.length) socket.unshift(chunk.subarray(newline + 1));
      clearTimeout(timer);
      opened = true;
      resolve(baud ?? null);
      return;
    }
    if (!outputEnabled) {
      finish('protocol-error');
      return;
    }
    try {
      if (onOutput(chunk) === false) {
        outputEnabled = false;
        socket.pause();
      }
    } catch {
      finish('consumer-error');
    }
  }

  const link = Object.freeze({
    ready,
    write(bytes) {
      if (!opened || !access() || !Buffer.isBuffer(bytes) || !bytes.length) return false;
      if (bytes.length > MAX_QUEUE || socket.writableLength + bytes.length > MAX_QUEUE) return false;
      try {
        socket.write(bytes);
        return true;
      } catch {
        finish('disconnected');
        return false;
      }
    },
    resumeOutput() {
      if (!opened || !access()) return false;
      outputEnabled = true;
      socket.resume();
      return true;
    },
    check: access,
    close() {
      finish('closed');
    }
  });
  if (!access()) return link;
  try {
    socket = connect({ path: socketPath, highWaterMark: MAX_QUEUE });
    socket.on('error', () => finish(opened ? 'disconnected' : 'worker-offline'));
    socket.on('end', () => finish(opened ? 'disconnected' : 'worker-offline'));
    socket.on('close', () => finish(opened ? 'disconnected' : 'worker-offline'));
    socket.on('data', data);
    socket.once('connect', () => {
      if (access()) socket.write('OPEN ' + portId + ' ' + enrollment + '\n');
    });
    monitor = setInterval(access, AUTH_CHECK_MS);
    monitor.unref();
    timer = setTimeout(() => finish('timeout'), handshakeMs);
    timer.unref();
  } catch {
    finish('worker-offline');
  }
  return link;
}

module.exports = { openSerialLink, MAX_QUEUE };
