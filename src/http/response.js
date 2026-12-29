'use strict';
const { err } = require('../core/validation');
async function readWithLimit(req, limit) {
  const length = req.headers['content-length'];
  if (length !== undefined && (!/^\d+$/.test(length) || Number(length) > limit)) err('Payload too large', 413);
  let size = 0;
  const chunks = [];
  // Do not destroy the socket before sending a bounded rejection.
  for await (const chunk of req.iterator({ destroyOnReturn: false })) {
    size += chunk.length;
    if (size > limit) err('Payload too large', 413);
    chunks.push(chunk);
  }
  let value;
  try {
    value = size ? JSON.parse(Buffer.concat(chunks, size).toString('utf8')) : {};
  } catch {
    err('Invalid JSON', 400);
  }
  if (!value || typeof value !== 'object' || Array.isArray(value)) err('JSON object required', 400);
  return value;
}
function send(res, status, obj) {
  res.writeHead(status, {
    'content-type': 'application/json',
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
    ...(status === 413 ? { connection: 'close' } : {})
  });
  res.end(JSON.stringify(obj));
}
const listenerOptions = {
  requestTimeout: 30000,
  headersTimeout: 10000,
  keepAliveTimeout: 5000,
  connectionsCheckingInterval: 1000,
  maxHeaderSize: 16384
};
function gate(max = 32, maxUploads = 4, reserve = 0, cancelReserve = 0) {
  let active = 0,
    uploads = 0;
  return (req, res, upload = false, control = false, reject = true) => {
    const ceiling =
      control === 'cancel'
        ? max
        : control === true
          ? max - cancelReserve
          : control === 'owner'
            ? max - Math.max(Math.ceil(reserve / 2), cancelReserve)
            : max - Math.max(reserve, cancelReserve);
    if (active >= ceiling || (upload && uploads >= maxUploads)) {
      if (reject) {
        res.setHeader('Connection', 'close');
        send(res, 429, { error: 'Too many active requests' });
      }
      return false;
    }
    active++;
    if (upload) uploads++;
    let released = false;
    const release = () => {
      if (released) return;
      released = true;
      active--;
      if (upload) uploads--;
    };
    res.once('finish', release);
    res.once('close', release);
    return true;
  };
}
function configureListener(server) {
  server.maxConnections = 128;
  server.setTimeout(45000, socket => socket.destroy());
  return server;
}
module.exports = { readWithLimit, send, listenerOptions, gate, configureListener };
