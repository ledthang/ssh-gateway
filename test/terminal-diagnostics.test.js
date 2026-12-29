'use strict';
const test = require('node:test'),
  assert = require('node:assert/strict');
const { sshFailureStage, terminalFailureFrame, promiseSSH } = require('../src/ssh/connection');

test('only structured evidence classifies a failed SSH attempt', () => {
  const socket = (code, syscall) => ({ level: 'client-socket', code, syscall });
  for (const code of ['ENOTFOUND', 'EAI_AGAIN', 'EAI_FAIL'])
    assert.equal(sshFailureStage(socket(code, 'getaddrinfo')), 'dns');
  for (const code of ['ECONNREFUSED', 'ENETUNREACH', 'EHOSTUNREACH', 'ETIMEDOUT'])
    assert.equal(sshFailureStage(socket(code, 'connect')), 'tcp');
  assert.equal(sshFailureStage(socket('ETIMEDOUT', 'read')), 'unknown');
  assert.equal(sshFailureStage({ level: 'client-authentication' }), 'authentication');
  assert.equal(sshFailureStage(Error('fixture handshake failure'), true), 'host_trust');
  assert.equal(sshFailureStage({ sshStage: 'gateway' }, true), 'gateway');
  for (const error of [
    null,
    Error('fixture mentions DNS or authentication'),
    { code: 'ENOTFOUND' },
    { level: 'client-timeout' }
  ])
    assert.equal(sshFailureStage(error), 'unknown');
});

test('terminal error frames have a closed schema and never echo connection error text', async () => {
  const privateError = Object.assign(Error('synthetic raw /private/key/path'), { stack: 'synthetic raw stack' });
  assert.deepEqual(terminalFailureFrame(sshFailureStage(privateError)), terminalFailureFrame('unknown'));
  const messages = new Set();
  for (const stage of [
    'gateway',
    'dns',
    'tcp',
    'host_trust',
    'authentication',
    'terminal_startup',
    'terminal_io',
    'unknown'
  ]) {
    const frame = terminalFailureFrame(stage);
    assert.deepEqual(Object.keys(frame), ['type', 'stage', 'message']);
    assert.equal(frame.type, 'error');
    assert.equal(frame.stage, stage);
    messages.add(frame.message);
  }
  assert.equal(messages.size, 8);
  assert.equal(terminalFailureFrame('unrecognized').stage, 'unknown');
  await assert.rejects(
    promiseSSH(1, () => null, '', ''),
    error => error.status === 403 && sshFailureStage(error) === 'gateway'
  );
});
