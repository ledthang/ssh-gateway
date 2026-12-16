'use strict';

// Keep completed responses in the same budget as outstanding requests.
// The enclosing operation owns the idle deadline and aborts the SFTP channel.
function requestWindow() {
  const pending = [];
  let failure;
  function check() {
    if (failure) throw failure;
  }
  function push(request) {
    check();
    pending.push(
      request().catch(error => {
        failure ??= error || Error('SFTP request failed');
      })
    );
  }
  async function take() {
    const result = await pending.shift();
    check();
    return result;
  }
  async function drain() {
    await Promise.all(pending);
    check();
  }
  return {
    push,
    take,
    drain,
    check,
    get length() {
      return pending.length;
    }
  };
}
module.exports = { requestWindow, STREAM_WINDOW: 32 };
