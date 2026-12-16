'use strict';
const test = require('node:test'),
  assert = require('node:assert/strict');
const fs = require('node:fs');
const connection = require('../src/ssh/connection');

function load(prepare) {
  const original = connection.prepareCommand,
    modulePath = require.resolve('../src/ssh/command');
  connection.prepareCommand = prepare;
  delete require.cache[modulePath];
  try {
    return require(modulePath).runCommand;
  } finally {
    connection.prepareCommand = original;
    delete require.cache[modulePath];
  }
}
const ignored = () => {};

test('invalid SSH configuration fails before the job is marked running', async () => {
  const runCommand = load(() => {
    throw new Error('missing key');
  });
  let started = false;
  const result = await runCommand({
    DIR: '.',
    target: {},
    command: 'true',
    starting: () => (started = true),
    spawned: ignored,
    timedOut: ignored,
    stdout: ignored,
    stderr: ignored
  });
  assert.deepEqual(result, { failure: 'configuration' });
  assert.equal(started, false);
});

test('a failed state write removes prepared credentials and never spawns', async () => {
  let cleaned = 0,
    spawned = false;
  const runCommand = load(() => ({ args: ['-V'], cleanup: () => cleaned++ }));
  await assert.rejects(
    runCommand({
      DIR: '.',
      target: {},
      command: 'true',
      starting: () => {
        throw new Error('storage unavailable');
      },
      spawned: () => (spawned = true),
      timedOut: ignored,
      stdout: ignored,
      stderr: ignored
    }),
    /storage unavailable/
  );
  assert.equal(cleaned, 1);
  assert.equal(spawned, false);
});

test(
  'command runs in its own process group, streams output and cleans up credentials',
  { skip: !fs.existsSync('/usr/bin/ssh') },
  async () => {
    let cleaned = 0,
      child = null,
      errors = '';
    const runCommand = load(() => ({ args: ['-V'], cleanup: () => cleaned++ }));
    const result = await runCommand({
      DIR: '.',
      target: {},
      command: 'true',
      starting: ignored,
      spawned: started => (child = started),
      timedOut: ignored,
      stdout: ignored,
      stderr: b => (errors += b)
    });
    assert.equal(result.code, 0);
    assert.match(errors, /OpenSSH/);
    assert.ok(child.pid > 0);
    assert.ok(cleaned >= 1);
  }
);

test(
  'a failed spawn callback terminates the child and cleans up credentials',
  { skip: !fs.existsSync('/usr/bin/ssh') },
  async () => {
    let cleaned = 0;
    const runCommand = load(() => ({ args: ['-V'], cleanup: () => cleaned++ }));
    await assert.rejects(
      runCommand({
        DIR: '.',
        target: {},
        command: 'true',
        starting: ignored,
        spawned: () => {
          throw Error('fixture spawn callback');
        },
        timedOut: ignored,
        stdout: ignored,
        stderr: ignored
      }),
      /fixture spawn callback/
    );
    assert.equal(cleaned, 1);
  }
);

test(
  'a failed output callback rejects the job and cleans up credentials',
  { skip: !fs.existsSync('/usr/bin/ssh') },
  async () => {
    let cleaned = 0;
    const runCommand = load(() => ({ args: ['-V'], cleanup: () => cleaned++ }));
    await assert.rejects(
      runCommand({
        DIR: '.',
        target: {},
        command: 'true',
        starting: ignored,
        spawned: ignored,
        timedOut: ignored,
        stdout: ignored,
        stderr: () => {
          throw Error('fixture output callback');
        }
      }),
      /fixture output callback/
    );
    assert.equal(cleaned, 1);
  }
);
