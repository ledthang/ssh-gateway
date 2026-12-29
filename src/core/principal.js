'use strict';
function actorName(actor) {
  return actor?.source === 'key'
    ? 'key:' + actor.key_id + ':user:' + actor.id
    : actor?.source === 'session'
      ? 'user:' + actor.id
      : 'system';
}
// Who performs an administrative action. Transport builds it from the
// authenticated actor; services read its fields and never parse `name`, which
// is only the audit attribution.
function principalOf(actor) {
  const user = actor?.source === 'session' || actor?.source === 'key';
  return Object.freeze({
    name: actorName(actor),
    userId: user ? actor.id : null,
    session: actor?.source === 'session'
  });
}
function systemPrincipal(name = 'system') {
  return Object.freeze({ name, userId: null, session: false });
}
module.exports = { actorName, principalOf, systemPrincipal };
