'use strict';
const path = require('node:path');
const { spawn } = require('node:child_process');
const { prepareCommand } = require('./connection');

const COMMAND_TIMEOUT_MS = 30000;

// Runs one non-interactive SSH command in its own process group. Callers own job
// state, authorization rechecks and output storage. The runner also terminates
// the process group if a consumer fails or the deadline expires.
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
  let callbackError, processError;
  const stop = () => {
    if (!child.pid) return;
    try {
      process.kill(-child.pid, 'SIGKILL');
    } catch {
      // The process may already have exited.
    }
  };
  const invoke = (callback, ...args) => {
    if (callbackError) return;
    try {
      callback(...args);
    } catch (error) {
      callbackError = error instanceof Error ? error : Error('SSH command callback failed');
      stop();
    }
  };
  const closed = new Promise(resolve => {
    child.once('error', error => {
      processError = error.message;
    });
    child.once('close', (code, signal) => resolve({ code, signal }));
  });
  const timeout = setTimeout(() => {
    invoke(timedOut);
    stop();
  }, COMMAND_TIMEOUT_MS);
  try {
    child.stdout.on('data', data => invoke(stdout, data));
    child.stderr.on('data', data => invoke(stderr, data));
    invoke(spawned, child);
    const result = await closed;
    if (callbackError) throw callbackError;
    return processError ? { ...result, code: null, error: processError } : result;
  } finally {
    clearTimeout(timeout);
    prepared.cleanup();
  }
}

module.exports = { runCommand };
