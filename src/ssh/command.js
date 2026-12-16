'use strict';
const path = require('node:path');
const { spawn } = require('node:child_process');
const { prepareCommand } = require('./connection');

const COMMAND_TIMEOUT_MS = 30000;

// Runs one non-interactive SSH command in its own process group. Callers own job
// state, authorization rechecks, output storage and termination.
async function runCommand({ DIR, target, command, starting, spawned, timedOut, stdout, stderr }) {
  let prepared;
  try {
    prepared = prepareCommand(DIR, target, command);
  } catch {
    /* Missing or invalid credentials fail closed. */
  }
  if (!prepared) return { failure: 'configuration' };
  try {
    starting();
  } catch (error) {
    prepared.cleanup();
    throw error;
  }
  let child;
  try {
    child = spawn('/usr/bin/ssh', prepared.args, {
      env: { PATH: '/usr/bin:/bin', HOME: path.resolve(DIR) },
      stdio: ['ignore', 'pipe', 'pipe'],
      detached: true
    });
  } catch {
    prepared.cleanup();
    return { failure: 'spawn' };
  }
  child.once('close', prepared.cleanup);
  child.once('error', prepared.cleanup);
  spawned(child);
  child.stdout.on('data', stdout);
  child.stderr.on('data', stderr);
  const timeout = setTimeout(timedOut, COMMAND_TIMEOUT_MS);
  const result = await new Promise(resolve => {
    child.once('error', e => resolve({ code: null, error: e.message }));
    child.once('close', (code, signal) => resolve({ code, signal }));
  });
  clearTimeout(timeout);
  return result;
}

module.exports = { runCommand };
