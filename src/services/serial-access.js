'use strict';

const { randomBytes, randomUUID } = require('node:crypto');
const { actorName } = require('../core/principal');
const { err, num } = require('../core/validation');

const PORT = /^[a-z0-9][a-z0-9_-]{0,31}$/;
const GENERATION = /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/;
const isSerialEnrollment = value => typeof value === 'string' && value.length === 36 && GENERATION.test(value);
const TICKET = /^sgs_[A-Za-z0-9_-]{43}$/;
const TICKET_TTL = 15000,
  MAX_TICKETS = 128;

function loadSerialPort(value) {
  if (value === undefined || value === '') return null;
  const invalid = () => {
    throw Error('Invalid SERIAL_PORT_JSON: expected one port ID, label and enrollment UUIDv4');
  };
  if (typeof value !== 'string' || value.length > 1024) invalid();
  let entry;
  try {
    entry = JSON.parse(value);
  } catch {
    invalid();
  }
  if (
    !entry ||
    typeof entry !== 'object' ||
    Array.isArray(entry) ||
    Object.keys(entry).length !== 3 ||
    typeof entry.id !== 'string' ||
    entry.id !== entry.id.trim() ||
    !PORT.test(entry.id) ||
    !isSerialEnrollment(entry.enrollment) ||
    typeof entry.label !== 'string' ||
    entry.label.length > 64 ||
    /[^\x20-\x7e]/.test(entry.label) ||
    !entry.label.trim()
  )
    invalid();
  return Object.freeze({ id: entry.id, label: entry.label.trim(), enrollment: entry.enrollment });
}

function createSerialAccess({
  db,
  one,
  exec,
  transaction,
  audit,
  hash,
  retention,
  webAuth,
  serialPort,
  now = Date.now
}) {
  db.exec(`CREATE TABLE IF NOT EXISTS serial_grants(
  port_id TEXT NOT NULL,
  user_id INTEGER NOT NULL REFERENCES web_users(id) ON DELETE CASCADE,
  enrollment TEXT NOT NULL,
  revision TEXT NOT NULL,
  PRIMARY KEY(port_id,user_id)
 )`);
  // An absent or changed deployment enrollment must not resurrect grants
  // when a prior configuration is restored after a restart.
  if (serialPort)
    exec('DELETE FROM serial_grants WHERE port_id<>? OR enrollment<>?', serialPort.id, serialPort.enrollment);
  else exec('DELETE FROM serial_grants');
  const tickets = new Map();
  const isConfigured = id => !!serialPort && id === serialPort.id;

  function grantFor(actor, id) {
    if (!isConfigured(id) || !webAuth.liveMfaHuman(actor)) return null;
    return (
      one(
        'SELECT revision FROM serial_grants WHERE port_id=? AND user_id=? AND enrollment=?',
        id,
        actor.id,
        serialPort.enrollment
      )?.revision ?? null
    );
  }

  // Selection is a comparison value, not a bearer credential. It changes
  // on replacement of the enrollment or the user's explicit grant.
  const selection = revision => hash(JSON.stringify([serialPort.id, serialPort.enrollment, revision]));
  function visiblePort(actor) {
    const revision = serialPort && grantFor(actor, serialPort.id);
    return revision ? { id: serialPort.id, label: serialPort.label, selection: selection(revision) } : null;
  }

  function manage(actor) {
    if (!webAuth.liveMfaHuman(actor) || actor.role !== 'admin') err('MFA-authenticated administrator required', 403);
    return {
      port: serialPort ? { id: serialPort.id, label: serialPort.label, enrollment: serialPort.enrollment } : null,
      grants: serialPort
        ? db
            .prepare(
              "SELECT g.user_id,u.username FROM serial_grants g JOIN web_users u ON u.id=g.user_id WHERE g.port_id=? AND g.enrollment=? AND u.kind='human' ORDER BY g.user_id"
            )
            .all(serialPort.id, serialPort.enrollment)
        : []
    };
  }
  function setGrant(actor, { port_id, user_id, enabled }) {
    if (!webAuth.liveMfaHuman(actor) || actor.role !== 'admin') err('MFA-authenticated administrator required', 403);
    if (!isConfigured(port_id)) err('Serial port unavailable', 404);
    const recipient = num(user_id);
    if (typeof enabled !== 'boolean') err('Expected explicit grant or revoke');
    return transaction(() => {
      let changed;
      if (enabled) {
        if (!one("SELECT 1 FROM web_users WHERE id=? AND kind='human' AND enabled=1", recipient))
          err('Active human account required', 404);
        retention.admitWrite();
        changed = exec(
          `INSERT INTO serial_grants(port_id,user_id,enrollment,revision) VALUES(?,?,?,?)
     ON CONFLICT(port_id,user_id) DO UPDATE SET enrollment=excluded.enrollment,revision=excluded.revision
     WHERE serial_grants.enrollment<>excluded.enrollment`,
          port_id,
          recipient,
          serialPort.enrollment,
          randomUUID()
        ).changes;
      } else {
        changed = exec('DELETE FROM serial_grants WHERE port_id=? AND user_id=?', port_id, recipient).changes;
      }
      if (changed)
        audit(
          actorName(actor),
          enabled ? 'serial.grant' : 'serial.revoke',
          JSON.stringify({ port_id, user_id: recipient })
        );
      return { ok: true };
    });
  }

  function stillAuthorized(actor, binding) {
    return (
      !!actor &&
      !!binding &&
      typeof binding.revision === 'string' &&
      actor.id === binding.userId &&
      actor.sessionHash === binding.sessionHash &&
      serialPort?.enrollment === binding.enrollment &&
      grantFor(actor, binding.portId) === binding.revision
    );
  }

  function issueTicket(actor, id, expectedSelection) {
    const revision = grantFor(actor, id);
    if (!revision) err('Serial port unavailable', 404);
    if (expectedSelection !== selection(revision))
      err('Serial enrollment or access changed. Select the port again.', 409);
    const time = now();
    // Exactly one pending ticket per credential. Neither storage nor access
    // logs receive the raw ticket, and unrelated credentials cannot evict it.
    for (const [key, row] of tickets)
      if (row.expires <= time || row.sessionHash === actor.sessionHash) tickets.delete(key);
    if (tickets.size >= MAX_TICKETS) err('Serial ticket capacity reached', 429);
    const ticket = 'sgs_' + randomBytes(32).toString('base64url');
    tickets.set(hash(ticket), {
      userId: actor.id,
      sessionHash: actor.sessionHash,
      portId: id,
      enrollment: serialPort.enrollment,
      revision,
      expires: time + TICKET_TTL
    });
    return { ticket, expires_in: TICKET_TTL / 1000 };
  }

  function consumeTicket(actor, id, ticket) {
    if (typeof ticket !== 'string' || ticket.length !== 47 || !TICKET.test(ticket)) return null;
    const key = hash(ticket),
      binding = tickets.get(key);
    if (!binding || binding.portId !== id || binding.userId !== actor?.id || binding.sessionHash !== actor.sessionHash)
      return null;
    tickets.delete(key);
    if (binding.expires <= now() || !stillAuthorized(actor, binding)) return null;
    return Object.freeze(binding);
  }
  return Object.freeze({ visiblePort, manage, setGrant, stillAuthorized, issueTicket, consumeTicket });
}
module.exports = { loadSerialPort, createSerialAccess, isSerialEnrollment };
