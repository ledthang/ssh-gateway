'use strict';

const { actorName } = require('../core/principal');
const { err, num } = require('../core/validation');

const kinds = ['kvm', 'hypervisor'];
const UUID_V4 = /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/;

function loadRecoveryDestinations(value) {
  if (!value) return new Map();
  const invalid = () => {
    throw Error(
      'Invalid RECOVERY_CONSOLES_JSON: use host ID, SSH address/port and HTTPS console origins or a serial enrollment UUIDv4'
    );
  };
  if (typeof value !== 'string' || value.length > 65536) invalid();
  let rows;
  try {
    rows = JSON.parse(value);
  } catch {
    invalid();
  }
  if (!Array.isArray(rows) || rows.length > 256) invalid();
  const destinations = new Map();
  for (const row of rows) {
    if (
      !row ||
      typeof row !== 'object' ||
      Array.isArray(row) ||
      Object.keys(row).some(key => !['host_id', 'address', 'port', 'serial_enrollment', ...kinds].includes(key))
    )
      invalid();
    const { host_id, address, port } = row;
    if (
      !Number.isSafeInteger(host_id) ||
      host_id < 1 ||
      destinations.has(host_id) ||
      typeof address !== 'string' ||
      address.length > 253 ||
      !/^[A-Za-z0-9][A-Za-z0-9.-]*$/.test(address) ||
      !Number.isInteger(port) ||
      port < 1 ||
      port > 65535
    )
      invalid();
    const links = {};
    for (const kind of kinds) {
      if (!Object.hasOwn(row, kind)) continue;
      const raw = row[kind];
      if (typeof raw !== 'string' || raw.length > 512 || !/^https:\/\/[A-Za-z0-9.-]+(?::[0-9]{1,5})?\/?$/.test(raw))
        invalid();
      let url;
      try {
        url = new URL(raw);
      } catch {
        invalid();
      }
      if (url.protocol !== 'https:' || url.username || url.password || url.pathname !== '/' || url.search || url.hash)
        invalid();
      links[kind] = url.origin + '/';
    }
    const serial = row.serial_enrollment;
    if (
      Object.hasOwn(row, 'serial_enrollment') &&
      (typeof serial !== 'string' || serial.length !== 36 || !UUID_V4.test(serial))
    )
      invalid();
    if (!serial && !Object.keys(links).length) invalid();
    destinations.set(host_id, { address, port, links, ...(serial ? { serial } : {}) });
  }
  return destinations;
}

function createRecovery({
  one,
  many,
  exec,
  transaction,
  webAuth,
  audit,
  recoveryDestinations = new Map(),
  serialEnabled,
  serialPort,
  serialAccess
}) {
  function hostRecord(id) {
    return one('SELECT id,address,port,enabled,suspended FROM hosts WHERE id=? AND archived=0', id);
  }
  function boundDestination(host) {
    if (!host) return null;
    const entry = recoveryDestinations.get(host.id);
    return entry?.address === host.address && entry?.port === host.port ? entry : null;
  }
  function serialBound(destination) {
    return !!(serialEnabled && serialPort && destination?.serial === serialPort.enrollment);
  }
  function saved(id) {
    return one('SELECT notes,kvm,hypervisor,shared FROM host_recovery WHERE host_id=?', id);
  }
  function manage(actor, id) {
    if (!webAuth.ownsHost(actor, id)) err('Host owner session required', 403);
    const destination = boundDestination(hostRecord(id));
    const available = Object.keys(destination?.links ?? {});
    if (serialBound(destination)) available.push('serial');
    const current = saved(id);
    return {
      available,
      notes: current?.notes ?? '',
      shared: !!current?.shared,
      kvm: available.includes('kvm') && !!current?.kvm,
      hypervisor: available.includes('hypervisor') && !!current?.hypervisor
    };
  }
  function read(actor, id) {
    if (!webAuth.liveHuman(actor) || !webAuth.scope(actor, 'web:read')) err('Human browser session required', 403);
    const host = hostRecord(id);
    const owner = webAuth.ownsHost(actor, id);
    // Ownership and any live Terminal grant can identify the host. Only the owner
    // may see private recovery data. Transport reachability is not tested here.
    if (
      !host ||
      (!owner &&
        (!host.enabled ||
          host.suspended ||
          !many('SELECT id FROM identities WHERE host_id=? AND enabled=1 AND archived=0', id).some(identity =>
            webAuth.canIdentity(actor, identity.id)
          )))
    )
      err('Recovery details unavailable', 404);
    const current = saved(id);
    if (host.suspended || (!owner && !current?.shared)) return { configured: false };
    const destination = boundDestination(host),
      available = destination?.links ?? {};
    const links = kinds
      .filter(kind => current?.[kind] && available[kind])
      .map(kind => ({ kind, url: available[kind] }));
    const serial = serialBound(destination) ? serialAccess.visiblePort(actor) : null,
      notes = current?.notes ?? '';
    return links.length || serial || notes
      ? { configured: true, links, notes, ...(serial ? { serial } : {}) }
      : { configured: false };
  }
  function update(actor, data) {
    const id = num(data.host_id);
    if (!webAuth.ownsHost(actor, id)) err('Host owner session required', 403);
    if (
      Object.keys(data).some(key => !['host_id', 'notes', 'shared', ...kinds].includes(key)) ||
      typeof data.notes !== 'string' ||
      data.notes.length > 500 ||
      [...data.notes].some(ch => ch.charCodeAt(0) < 32 && ch !== '\n' && ch !== '\t') ||
      [data.shared, data.kvm, data.hypervisor].some(value => typeof value !== 'boolean')
    )
      err('Invalid recovery settings');
    return transaction(() => {
      const status = manage(actor, id);
      if (kinds.some(kind => data[kind] && !status.available.includes(kind)))
        err('Recovery console is not configured for this host', 409);
      const notes = data.notes.trim();
      if (!notes && !data.kvm && !data.hypervisor && !(status.available.includes('serial') && data.shared))
        exec('DELETE FROM host_recovery WHERE host_id=?', id);
      else
        exec(
          `INSERT INTO host_recovery(host_id,notes,kvm,hypervisor,shared) VALUES(?,?,?,?,?)
      ON CONFLICT(host_id) DO UPDATE SET notes=excluded.notes,kvm=excluded.kvm,hypervisor=excluded.hypervisor,shared=excluded.shared`,
          id,
          notes,
          Number(data.kvm),
          Number(data.hypervisor),
          Number(data.shared)
        );
      audit(actorName(actor), 'host.recovery.update', id);
      return { ok: true };
    });
  }
  return { read, manage, update };
}

module.exports = { loadRecoveryDestinations, createRecovery };
