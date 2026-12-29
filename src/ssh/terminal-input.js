'use strict';
const MAX_INPUT_BYTES = 256 * 1024;

// ssh2 Channel is a Node Writable: writableLength includes the in-flight
// write and queued writes. Buffers make this a UTF-8 byte budget.
function createTerminalInput(stream, { pause, resume, overflow, limit = MAX_INPUT_BYTES }) {
  let stopped = false,
    paused = false;
  const drained = () => {
    if (paused) {
      paused = false;
      resume();
    }
  };
  stream.on('drain', drained);
  function stop() {
    if (stopped) return;
    stopped = true;
    stream.removeListener('drain', drained);
    drained();
  }
  function write(text) {
    if (stopped) return false;
    const bytes = Buffer.from(text, 'utf8');
    if (stream.writableLength + bytes.length > limit) {
      stop();
      overflow();
      return false;
    }
    if (!stream.write(bytes) && !paused) {
      paused = true;
      pause();
    }
    return true;
  }
  return { write, stop };
}
module.exports = { createTerminalInput, MAX_INPUT_BYTES };
