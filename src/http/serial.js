'use strict';

const { WebSocketServer, WebSocket } = require('ws');
const { actorName } = require('../core/principal');
const { err } = require('../core/validation');
const { openSerialLink, MAX_QUEUE } = require('../services/serial-link');

const PROTOCOL = 'ssh-gateway-serial',
  SOCKET_PATH = '/run/ssh-gateway-serial/console.sock';
const TICKET = /^sgs_[A-Za-z0-9_-]{43}$/;
const OUTPUT_LIMIT = 128 * 1024;
const CLOSE_REASONS = new Set([
  'busy',
  'adapter-offline',
  'worker-offline',
  'disconnected',
  'revoked',
  'timeout',
  'protocol-error',
  'consumer-error',
  'overflow',
  'closed',
  'shutdown',
  'storage'
]);
function strictOrigin(req) {
  const { origin, host } = req.headers;
  if (typeof origin !== 'string' || typeof host !== 'string') return false;
  try {
    const url = new URL(origin);
    return url.protocol === 'https:' && url.host === host && url.origin === origin;
  } catch {
    return false;
  }
}

function createSerialWeb({
  serialEnabled,
  serialPort,
  serialAccess,
  webAuth,
  audit,
  retention,
  openLink = openSerialLink
}) {
  let current = null,
    closed = false;
  const wss = new WebSocketServer({
    noServer: true,
    maxPayload: MAX_QUEUE,
    perMessageDeflate: false,
    handleProtocols: p => (p.has(PROTOCOL) ? PROTOCOL : false)
  });
  const enabled = () => !!serialEnabled && !!serialPort && !closed;
  const permit = (actor, binding) => {
    try {
      return enabled() && !retention.failed() && serialAccess.stillAuthorized(actor, binding);
    } catch {
      return false;
    }
  };
  function record(actor, action, reason) {
    try {
      audit(actorName(actor), action, JSON.stringify({ port_id: serialPort.id, ...(reason ? { reason } : {}) }));
      return true;
    } catch {
      retention.fault();
      return false;
    }
  }
  function finish(session, reason, signal = true) {
    if (current !== session) return;
    current = null;
    session.link?.close();
    const code = CLOSE_REASONS.has(reason) ? reason : 'protocol-error';
    record(session.actor, 'serial.close', code);
    if (signal && session.ws.readyState === WebSocket.OPEN) {
      session.ws.close(code === 'closed' ? 1000 : code === 'revoked' ? 1008 : 1011, code);
      // Cap resources even if the browser does not complete the closing handshake.
      const timer = setTimeout(() => session.ws.terminate(), 500);
      timer.unref();
      session.ws.once('close', () => clearTimeout(timer));
    } else session.ws.terminate();
  }

  function api(req, pathname, data, actor) {
    if (!enabled()) err('Serial unavailable', 404);
    if (!webAuth.liveMfaHuman(actor)) err('MFA-authenticated browser session required', 403);
    if (req.method === 'POST' && (!strictOrigin(req) || !webAuth.csrf(actor, req))) err('Serial request rejected', 403);
    if (pathname === '/api/serial/state') {
      if (req.method !== 'GET') err('GET required', 405);
      return { port: serialAccess.visiblePort(actor) };
    }
    if (pathname === '/api/serial/grants') {
      if (req.method === 'GET') return serialAccess.manage(actor);
      if (req.method !== 'POST') err('POST required', 405);
      if (Object.keys(data).some(k => !['port_id', 'user_id', 'enabled', 'expected_enrollment'].includes(k)))
        err('Invalid serial grant');
      // Check management authority before comparing the deployment revision.
      if (actor.role !== 'admin') err('MFA-authenticated administrator required', 403);
      if (data.expected_enrollment !== serialPort.enrollment)
        err('Serial enrollment changed. Refresh before changing access.', 409);
      const result = serialAccess.setGrant(actor, data);
      if (current && !permit(current.actor, current.binding)) finish(current, 'revoked');
      return result;
    }
    if (pathname === '/api/serial/ticket') {
      if (req.method !== 'POST') err('POST required', 405);
      if (
        Object.keys(data).length !== 2 ||
        typeof data.port_id !== 'string' ||
        typeof data.selection !== 'string' ||
        !/^[a-f0-9]{64}$/.test(data.selection)
      )
        err('Expected exact serial port ID and selection');
      if (retention.failed()) err('Serial unavailable', 503);
      return serialAccess.issueTicket(actor, data.port_id, data.selection);
    }
    err('Serial endpoint unavailable', 404);
  }

  function upgrade(req, socket, head) {
    if (!enabled() || req.url !== '/ws/serial' || !strictOrigin(req) || req.headers.authorization)
      return socket.destroy();
    const values = String(req.headers['sec-websocket-protocol'] || '')
      .split(',')
      .map(s => s.trim());
    if (values.length !== 2 || values[0] !== PROTOCOL || values[1].length !== 47 || !TICKET.test(values[1]))
      return socket.destroy();
    const actor = webAuth.authenticate(req, false);
    if (!webAuth.liveMfaHuman(actor)) return socket.destroy();
    const binding = serialAccess.consumeTicket(actor, serialPort.id, values[1]);
    if (!binding || !permit(actor, binding)) return socket.destroy();
    wss.handleUpgrade(req, socket, head, ws => {
      if (current) {
        ws.on('error', () => ws.terminate());
        ws.close(1013, 'busy');
        const timer = setTimeout(() => ws.terminate(), 500);
        timer.unref();
        ws.once('close', () => clearTimeout(timer));
        return;
      }
      const session = { ws, actor, binding, link: null, ready: false };
      current = session;
      ws.binaryType = 'nodebuffer';
      ws.on('close', () => finish(session, 'closed', false));
      ws.on('error', () => finish(session, 'disconnected', false));
      ws.on('message', (data, binary) => {
        if (!permit(actor, binding)) return finish(session, 'revoked');
        if (!session.ready || !binary || !Buffer.isBuffer(data) || !data.length)
          return finish(session, 'protocol-error');
        if (!session.link.write(data)) finish(session, 'overflow');
      });
      try {
        const link = openLink({
          socketPath: SOCKET_PATH,
          portId: serialPort.id,
          enrollment: serialPort.enrollment,
          authorized: () => current === session && ws.readyState === WebSocket.OPEN && permit(actor, binding),
          onOutput(bytes) {
            if (ws.readyState !== WebSocket.OPEN || !permit(actor, binding)) {
              finish(session, 'revoked');
              return false;
            }
            if (ws.bufferedAmount + bytes.length > OUTPUT_LIMIT) {
              finish(session, 'overflow');
              return false;
            }
            ws.send(bytes, { binary: true }, error => {
              if (error) finish(session, 'disconnected', false);
            });
            return true;
          },
          onClose: reason => finish(session, reason)
        });
        session.link = link;
        link.ready
          .then(baud => {
            if (current !== session) return;
            if (!permit(actor, binding) || ws.readyState !== WebSocket.OPEN) return finish(session, 'revoked');
            if (!record(actor, 'serial.open')) return finish(session, 'storage');
            session.ready = true;
            ws.send(baud === null ? 'READY' : 'READY ' + baud, error => {
              if (error) finish(session, 'disconnected', false);
            });
            link.resumeOutput();
          })
          .catch(error => finish(session, error.code));
      } catch {
        finish(session, 'worker-offline');
      }
    });
  }

  function shutdown() {
    closed = true;
    if (current) finish(current, 'shutdown', false);
    wss.close();
  }
  return { api, upgrade, shutdown };
}
module.exports = { createSerialWeb };
