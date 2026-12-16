'use strict';
function actorName(actor) {
  return actor?.source === 'key'
    ? 'key:' + actor.key_id + ':user:' + actor.id
    : actor?.source === 'session'
      ? 'user:' + actor.id
      : 'system';
}
module.exports = { actorName };
