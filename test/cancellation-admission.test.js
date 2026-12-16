'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { EventEmitter } = require('node:events');
const { gate } = require('../src/http/response');
const { reservedControl } = require('../src/http/control');
const { createMcp } = require('../src/http/mcp');
const { err, str } = require('../src/core/validation');
function response() {
  const res = new EventEmitter();
  res.setHeader = () => {};
  res.writeHead = status => {
    res.status = status;
  };
  res.end = () => res.emit('finish');
  return res;
}
test('final cancellation tier is bounded and isolated from normal and administrative work', () => {
  const admit = gate(4, 1, 2, 1),
    a = response(),
    b = response(),
    c = response(),
    d = response();
  assert.ok(admit({}, a));
  assert.ok(admit({}, b));
  const ordinary = response();
  assert.equal(admit({}, ordinary), false);
  assert.equal(ordinary.status, 429);
  assert.ok(admit({}, c, false, true));
  assert.equal(admit({}, response(), false, true), false);
  assert.ok(admit({}, d, false, 'cancel'));
  assert.equal(admit({}, response(), false, 'cancel'), false);
  d.emit('finish');
  d.emit('close');
  assert.equal(admit({}, response(), false, true), false);
  assert.ok(admit({}, response(), false, 'cancel'));
});
test('SFTP cancellation reserve requires live scoped browser session, origin and CSRF', () => {
  let actor = null,
    origin = true,
    csrf = true;
  const auth = {
    authenticate: () => actor,
    liveHuman: a => a?.source === 'session' && a.live,
    sameOrigin: () => origin,
    csrf: () => csrf,
    scope: (a, s) => a.scopes.includes(s)
  };
  const req = { method: 'POST' };
  const tier = () => reservedControl('/api/sftp/cancel', req, auth);
  assert.equal(tier(), false);
  actor = { source: 'key', live: true, scopes: ['sftp:read'] };
  assert.equal(tier(), false);
  actor.source = 'session';
  actor.live = false;
  assert.equal(tier(), false);
  actor.live = true;
  origin = false;
  assert.equal(tier(), false);
  origin = true;
  csrf = false;
  assert.equal(tier(), false);
  csrf = true;
  actor.scopes = [];
  assert.equal(tier(), false);
  actor.scopes = ['sftp:read'];
  assert.equal(tier(), 'cancel');
  actor.scopes = ['sftp:write'];
  assert.equal(tier(), 'cancel');
  req.method = 'GET';
  assert.equal(tier(), false);
});
test('MCP overflow dispatches only owned cancellation after key checks', async () => {
  const requestGate = gate(3, 1, 0, 1),
    blockers = [response(), response()];
  blockers.forEach(r => assert.ok(requestGate({}, r)));
  const key = 'sgk_' + 'a'.repeat(32),
    other = 'sgk_' + 'b'.repeat(32),
    seen = [];
  const { mcpServer } = createMcp({
    requestGate,
    err,
    str,
    hash: v => v,
    webAuth: { sameOrigin: () => true, touchKey() {} },
    activeAgent: (_, value) => (value === key ? { id: 1, key_id: 1 } : value === other ? { id: 2, key_id: 2 } : null),
    cancelJob: (id, _actor, owner) => {
      if (id !== 'fixture-job' || owner !== 1) err('Job not found', 404);
      seen.push(owner);
      return { job_id: id, status: 'cancelled' };
    },
    retention: { fault() {} }
  });
  await new Promise(resolve => mcpServer.listen(0, '127.0.0.1', resolve));
  try {
    const post = (token, body) =>
      fetch('http://127.0.0.1:' + mcpServer.address().port + '/mcp', {
        method: 'POST',
        headers: { Authorization: 'Bearer ' + token, 'Content-Type': 'application/json' },
        body: JSON.stringify(body)
      });
    const cancel = {
      jsonrpc: '2.0',
      id: 1,
      method: 'tools/call',
      params: { name: 'cancel_job', arguments: { job_id: 'fixture-job' } }
    };
    const list = { jsonrpc: '2.0', id: 2, method: 'tools/list' };
    const busy = await post(key, list);
    assert.equal(busy.status, 429);
    await busy.json();
    const invalid = await post('invalid', cancel);
    assert.equal(invalid.status, 401);
    await invalid.json();
    const denied = await (await post(other, cancel)).json();
    assert.equal(denied.result.isError, true);
    assert.deepEqual(seen, []);
    const accepted = await (await post(key, cancel)).json();
    assert.equal(JSON.parse(accepted.result.content[0].text).status, 'cancelled');
    assert.deepEqual(seen, [1]);
    blockers[0].emit('finish');
    const normal = await post(key, list);
    assert.equal(normal.status, 200);
    assert.ok((await normal.json()).result.tools.length);
  } finally {
    blockers.forEach(r => r.emit('finish'));
    await new Promise(resolve => mcpServer.close(resolve));
  }
});
