// Track accepted writes until xterm reports that parsing has completed.
// A byte budget and a frame budget bound each terminal independently.
export const PARSER_BYTES = 1024 * 1024,
  PARSER_FRAMES = 256;
export function createParserQueue(terminal, { byteLimit = PARSER_BYTES, frameLimit = PARSER_FRAMES } = {}) {
  const encoder = new TextEncoder(),
    waiters = new Set();
  let bytes = 0,
    frames = 0,
    disposed = false;
  function settle(ok) {
    for (const waiter of [...waiters]) waiter(ok);
  }
  function write(data, done) {
    if (disposed || typeof data !== 'string' || data.length > byteLimit - bytes || frames >= frameLimit) return false;
    const size = encoder.encode(data).byteLength;
    if (size > byteLimit - bytes) return false;
    bytes += size;
    frames++;
    let finished = false;
    function complete(ok = true) {
      if (finished) return;
      finished = true;
      if (disposed) return;
      bytes -= size;
      frames--;
      try {
        if (ok) done?.();
      } finally {
        if (!frames) settle(true);
      }
    }
    try {
      terminal.write(data, complete);
      return true;
    } catch {
      complete(false);
      return false;
    }
  }
  function drain(signal) {
    if (disposed || signal?.aborted) return Promise.resolve(false);
    if (!frames) return Promise.resolve(true);
    return new Promise(resolve => {
      const finish = ok => {
        waiters.delete(finish);
        signal?.removeEventListener('abort', abort);
        resolve(ok);
      };
      const abort = () => finish(false);
      waiters.add(finish);
      signal?.addEventListener('abort', abort, { once: true });
    });
  }
  function dispose() {
    disposed = true;
    bytes = 0;
    frames = 0;
    settle(false);
  }
  return {
    write,
    drain,
    dispose,
    get bytes() {
      return bytes;
    },
    get frames() {
      return frames;
    }
  };
}
