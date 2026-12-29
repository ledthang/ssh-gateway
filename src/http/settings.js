'use strict';
const { send } = require('./response');
function createSettingsHandler({ limits, webAuth, reviewer, getDiscord, transaction, audit }) {
  return async function handleSettings(req, res, pathname, data, actor) {
    if (pathname === '/api/settings/transfers') {
      if (!webAuth.liveHuman(actor) || actor.role !== 'admin' || !webAuth.scope(actor, 'agents:manage'))
        return send(res, 403, { error: 'Human administrator session required' });
      if (req.method === 'POST') limits.update(data.gib, actor);
      else if (req.method !== 'GET') return send(res, 405, { error: 'GET required' });
      return send(res, 200, { gib: limits.bytes() / 2 ** 30 });
    }
    if (pathname === '/api/settings/discord/link') {
      if (!webAuth.liveHuman(actor)) return send(res, 403, { error: 'Human browser session required' });
      const discord = getDiscord();
      if (req.method === 'GET') return send(res, 200, discord.linkState(actor.id));
      if (req.method !== 'POST') return send(res, 405, { error: 'POST required' });
      if (data.action === 'unlink')
        return send(
          res,
          200,
          transaction(() => discord.unlink(actor.id))
        );
      const live = () => webAuth.liveMfaHuman(actor);
      if (!live()) return send(res, 403, { error: 'Sign in with your authenticator before linking Discord' });
      if (data.action === 'start') return send(res, 200, await discord.startLink(actor, live));
      if (data.action === 'confirm')
        return send(
          res,
          200,
          transaction(() => discord.finishLink(actor, data.code))
        );
      return send(res, 400, { error: 'Invalid Discord pairing action' });
    }
    if (pathname === '/api/settings/discord' || pathname === '/api/settings/discord/test') {
      if (
        actor.source !== 'session' ||
        actor.kind !== 'human' ||
        actor.role !== 'admin' ||
        !webAuth.stillActive(actor) ||
        !webAuth.scope(actor, 'agents:manage')
      )
        return send(res, 403, { error: 'Human administrator session required' });
      if (req.method === 'GET' && pathname === '/api/settings/discord') return send(res, 200, getDiscord().summary());
      if (req.method !== 'POST') return send(res, 405, { error: 'POST required' });
      if (pathname.endsWith('/test')) {
        if (data.revision !== getDiscord().summary().revision)
          return send(res, 409, { error: 'Discord settings changed' });
        const result = await getDiscord().test();
        if (!webAuth.stillActive(actor) || data.revision !== getDiscord().summary().revision)
          return send(res, 409, { error: 'Session or settings changed' });
        audit('user:' + actor.id, 'discord.connection.' + (result.ok ? 'passed' : 'failed'), 'discord');
        return send(res, 200, result);
      }
      transaction(() => {
        getDiscord().save(data);
        audit('user:' + actor.id, 'discord.settings.update', 'discord');
      });
      getDiscord().changed();
      return send(res, 200, getDiscord().summary());
    }
    if (pathname === '/api/settings/reviewer' || pathname === '/api/settings/reviewer/test') {
      const current = actor.source === 'session' ? webAuth.authenticate(req) : null;
      if (
        current?.source !== 'session' ||
        current.kind !== 'human' ||
        current.role !== 'admin' ||
        !webAuth.scope(current, 'agents:manage') ||
        (req.method === 'POST' && !webAuth.csrf(current, req))
      )
        return send(res, 403, { error: 'Human administrator session required' });
      if (req.method === 'GET' && pathname === '/api/settings/reviewer') return send(res, 200, reviewer.summary());
      if (req.method !== 'POST') return send(res, 405, { error: 'POST required' });
      if (pathname === '/api/settings/reviewer/test') {
        const revision = reviewer.summary().revision;
        if (data.revision !== revision) return send(res, 409, { error: 'Settings changed. Refresh before testing.' });
        const result = await reviewer.test();
        const after = webAuth.authenticate(req);
        if (
          !after ||
          after.source !== 'session' ||
          after.id !== current.id ||
          after.role !== 'admin' ||
          !webAuth.stillActive(after)
        )
          return send(res, 403, { error: 'Administrator session expired' });
        if (reviewer.summary().revision !== revision)
          return send(res, 409, { error: 'Settings changed during test. Refresh before testing.' });
        audit('user:' + current.id, 'reviewer.connection.' + (result.ok ? 'passed' : 'failed'), 'reviewer');
        return send(res, 200, result);
      }
      const settings = transaction(() => {
        const saved = reviewer.save(data);
        audit('user:' + current.id, 'reviewer.settings.update', 'reviewer');
        return saved;
      });
      return send(res, 200, settings);
    }

    return send(res, 404, { error: 'Not found' });
  };
}
module.exports = { createSettingsHandler };
