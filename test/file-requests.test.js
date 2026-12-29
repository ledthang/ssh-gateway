'use strict';
const test = require('node:test'),
  assert = require('node:assert/strict');
test('file requests bind session and identity, serialize per session and release on failure', async () => {
  const { createFileRequests } = await import('../public/assets/workspace/file-requests.mjs');
  let context = { session: 'fixture-a', identity: 7, dir: '/tmp', generation: 1 },
    release,
    calls = 0,
    updates = 0;
  const requests = createFileRequests({
    capture: () => context && { ...context },
    isCurrent: captured => !!context && Object.keys(captured).every(key => captured[key] === context[key]),
    onChange: () => updates++,
    api: async (route, data) => {
      calls++;
      assert.equal(route, '/api/sftp/list');
      assert.equal(data.identity_id, 7);
      assert.equal(data.session_id, 'fixture-a');
      assert.equal(data.path, '/tmp');
      return new Promise(resolve => {
        release = resolve;
      });
    }
  });
  const first = requests.run('list', { identity_id: 99, session_id: 'foreign' });
  assert.equal(requests.pendingFor('fixture-a').label, 'Loading directory…');
  await assert.rejects(requests.run('list'), /already running/);
  await Promise.resolve();
  assert.equal(calls, 1);
  release({ entries: [] });
  assert.deepEqual(await first, { entries: [] });
  assert.equal(requests.pendingFor('fixture-a'), undefined);
  assert.equal(updates, 2);
  const stale = requests.run('list');
  context = { ...context, generation: 2 };
  await assert.rejects(stale, /context changed/);
  assert.equal(calls, 1);
  assert.equal(requests.pendingFor('fixture-a'), undefined);
  assert.equal(updates, 4);
  context = null;
  await assert.rejects(requests.run('list'), /Connect to a host/);
});

test('cancel sends only the bound transfer ID and ignores a stale pane generation', async () => {
  const { createFileRequests } = await import('../public/assets/workspace/file-requests.mjs');
  let context = { session: 'fixture-a', identity: 7, dir: '/tmp', generation: 1 },
    release;
  const calls = [];
  const requests = createFileRequests({
    capture: () => ({ ...context }),
    isCurrent: record => Object.keys(record).every(key => record[key] === context[key]),
    onChange() {},
    api(route, data) {
      calls.push([route, data]);
      if (route.endsWith('/cancel')) return Promise.resolve({ ok: true });
      return new Promise(resolve => {
        release = resolve;
      });
    }
  });
  const download = requests.run('download', { path: '/tmp/file', identity_id: 99, transfer_id: 'other' });
  await Promise.resolve();
  const token = requests.pendingFor(context.session).transferId;
  assert.match(token, /^[a-f0-9]{32}$/);
  assert.equal(calls[0][1].transfer_id, token);
  context = { ...context, generation: 2 };
  await requests.cancel();
  assert.equal(calls.length, 1);
  context = { ...context, generation: 1 };
  await requests.cancel();
  await requests.cancel();
  assert.deepEqual(calls[1], ['/api/sftp/cancel', { identity_id: 7, session_id: 'fixture-a', transfer_id: token }]);
  assert.equal(calls.length, 2);
  release({});
  await download;
  assert.equal(requests.pendingFor(context.session), undefined);
});

test('file requests poll measured bytes and ignore a late response for an inactive pane', async () => {
  const { createFileRequests } = await import('../public/assets/workspace/file-requests.mjs');
  let context = { session: 'fixture-a', identity: 7, dir: '/tmp', generation: 1 },
    release,
    pollReply,
    announced;
  const polled = new Promise(resolve => {
    announced = resolve;
  });
  const requests = createFileRequests({
    capture: () => ({ ...context }),
    isCurrent: record => Object.keys(record).every(key => record[key] === context[key]),
    onChange() {},
    pollInterval: 1,
    api(route, data) {
      if (route.endsWith('/transfer-status')) {
        assert.equal(data.session_id, 'fixture-a');
        assert.equal(data.identity_id, 7);
        assert.equal(data.transfer_id, requests.pendingFor('fixture-a').transferId);
        return new Promise(resolve => {
          pollReply = resolve;
          announced();
        });
      }
      return new Promise(resolve => {
        release = resolve;
      });
    }
  });
  const result = requests.run('download', { path: '/tmp/example' });
  await polled;
  const operation = requests.pendingFor('fixture-a');
  context = { ...context, generation: 2 };
  pollReply({ phase: 'reading', bytes: 22, total: null });
  await Promise.resolve();
  assert.equal(operation.progress, null);
  release({});
  await result;
  assert.equal(requests.pendingFor('fixture-a'), undefined);
});
