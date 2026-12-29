'use strict';
const test = require('node:test'),
  assert = require('node:assert/strict');
const ui = () => import('../public/assets/workspace/terminal-diagnostics.mjs');

test('native SSH handoff includes only validated account and endpoint metadata', async () => {
  const { nativeSshCommand } = await ui();
  const host = { address: 'example.com', port: 2222, key_path: '/synthetic/key' },
    account = { username: 'operator' };
  assert.equal(nativeSshCommand(account, host), 'ssh -p 2222 -- operator@example.com');
  for (const address of ['-option', 'example.com;echo', 'example.com\n', 'example.com other', 'x'.repeat(254), null]) {
    assert.equal(nativeSshCommand(account, { ...host, address }), null);
  }
  for (const username of ['operator@other', 'operator\n', '-operator', 'operator;echo', null]) {
    assert.equal(nativeSshCommand({ username }, host), null);
  }
  for (const port of [0, 65536, 22.5, '22', null]) assert.equal(nativeSshCommand(account, { ...host, port }), null);
});

test('browser diagnostics use fixed categories and an unknown fallback', async () => {
  const { connectionFailure } = await ui();
  for (const stage of [
    'browser',
    'gateway',
    'dns',
    'tcp',
    'host_trust',
    'authentication',
    'terminal_startup',
    'terminal_io'
  ]) {
    assert.equal(connectionFailure(stage).stage, stage);
  }
  for (const stage of [null, 'constructor', 'unrecognized', ['tcp']])
    assert.equal(connectionFailure(stage).stage, 'unknown');
});
