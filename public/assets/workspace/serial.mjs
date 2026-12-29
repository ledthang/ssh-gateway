import { $ } from '../shared/dom.mjs';
import { api, state, notice } from './state.mjs';
import { createLatest } from '../shared/latest.mjs';
import { activate, closeTab, renderTabs } from './terminal.mjs';
import { INPUT_CHUNK_BYTES } from './terminal-paste.mjs';

const PROTOCOL = 'ssh-gateway-serial',
  OUTPUT_LIMIT = 128 * 1024,
  FRAME_LIMIT = 64 * 1024,
  INPUT_LIMIT = INPUT_CHUNK_BYTES + 16;
const READY_RATES = new Map([9600, 19200, 38400, 57600, 115200].map(baud => ['READY ' + baud, baud]));
const CLOSE_STATUS = new Map([
  ['busy', 'Port busy'],
  ['adapter-offline', 'Adapter offline'],
  ['worker-offline', 'Serial worker unavailable'],
  ['timeout', 'Session expired'],
  ['overflow', 'Buffer limit reached'],
  ['closed', 'Disconnected'],
  ['shutdown', 'Gateway stopped'],
  ['storage', 'Gateway storage unavailable'],
  ['protocol-error', 'Serial protocol error'],
  ['consumer-error', 'Serial connection lost']
]);
const encoder = new TextEncoder();
const portState = createLatest();
let port = null;

function samePort(a, b) {
  return (
    !!a && !!b && a.id === b.id && a.label === b.label && typeof a.selection === 'string' && a.selection === b.selection
  );
}
function serialTabAvailable(tab) {
  return samePort(tab.serial, port);
}
async function refreshSerialPort() {
  if (location.protocol !== 'https:') return;
  const current = portState.begin();
  let result;
  try {
    result = (await api('/api/serial/state')).port;
  } catch (error) {
    if (![401, 403, 404].includes(error.status)) return;
    result = null;
  }
  if (!current()) return;
  port = result || null;
  const entry = $('openSerial');
  entry.hidden = !port;
  if (port) entry.title = 'Open serial console: ' + port.label;
  else entry.removeAttribute('title');
  const tab = state.tabs.get('serial');
  if (tab && !serialTabAvailable(tab)) {
    closeTab('serial');
    notice('Serial access or enrollment changed.', true);
  }
  return port;
}
function openSerialTab(makeTab, expected = null) {
  if (!port || state.view !== 'terminal' || (expected && !samePort(expected, port))) return;
  if (state.tabs.has('serial')) {
    activate('serial');
    $('serialAction').focus();
  } else makeTab(port);
}
function isActive(tab) {
  return state.tabs.get('serial') === tab && state.current === 'serial' && state.view === 'terminal';
}
function syncSerialAction() {
  const tab = state.tabs.get(state.current),
    action = $('serialAction');
  action.hidden = !tab?.serial;
  if (!tab?.serial) return;
  const engaging = tab.status === 'Connected' || tab.status === 'Connecting';
  action.textContent = engaging ? 'Disconnect serial' : 'Connect serial';
  action.onclick = () => {
    if (!isActive(tab)) return;
    if (engaging) tab.cancelSerial?.();
    else void connectSerial(tab);
  };
}
function serialInput(tab, data, binary = false) {
  const ws = tab.ws;
  if (!isActive(tab) || !serialTabAvailable(tab) || tab.status !== 'Connected' || ws.readyState !== WebSocket.OPEN)
    return;
  if (!data || data.length > INPUT_LIMIT) {
    notice('Serial input limit reached.', true);
    return;
  }
  // Reserve capacity for the entire xterm input (including bracketed paste).
  // If we cannot accept it, send nothing rather than leave a partial paste.
  const size = binary ? data.length : encoder.encode(data).byteLength;
  if (ws.bufferedAmount + size > INPUT_LIMIT) {
    notice('Serial input is busy. Try again.', true);
    return;
  }
  try {
    ws.send(binary ? Uint8Array.from(data, ch => ch.charCodeAt(0)) : encoder.encode(data));
  } catch {
    tab.cancelSerial?.('Serial connection lost');
  }
}
async function connectSerial(tab) {
  if (!isActive(tab) || !serialTabAvailable(tab) || ['Connecting', 'Connected'].includes(tab.status)) return;
  const attempt = Symbol('serial attempt');
  tab.serialAttempt = attempt;
  let ws,
    timer,
    queued = 0;
  const live = () => state.tabs.get('serial') === tab && tab.serialAttempt === attempt;
  const stop = (status = 'Disconnected', close = true) => {
    clearTimeout(timer);
    if (!live()) return;
    tab.serialAttempt = null;
    tab.cancelSerial = null;
    if (close) ws?.close();
    tab.status = status;
    tab.serialBaud = null;
    renderTabs();
  };
  tab.cancelSerial = stop;
  tab.status = 'Connecting';
  renderTabs();
  timer = setTimeout(() => stop('Serial connection timed out'), 10000);
  try {
    // Consume parser work queued by the old transport before resetting xterm.
    // Its late protocol replies must not reach a fresh connection.
    await (tab.serialWrites || Promise.resolve());
    if (!live()) return;
    if (!isActive(tab) || !serialTabAvailable(tab)) {
      stop();
      return;
    }
    tab.terminal.reset();
    const ticket = await api('/api/serial/ticket', { port_id: tab.serial.id, selection: tab.serial.selection });
    if (!live()) return;
    if (!isActive(tab) || !serialTabAvailable(tab)) {
      stop();
      return;
    }
    ws = new WebSocket('wss://' + location.host + '/ws/serial', [PROTOCOL, ticket.ticket]);
    tab.ws = ws;
    ws.binaryType = 'arraybuffer';
    ws.onmessage = event => {
      if (!live()) return;
      const baud = READY_RATES.get(event.data);
      if (tab.status === 'Connecting' && (event.data === 'READY' || baud !== undefined) && ws.protocol === PROTOCOL) {
        clearTimeout(timer);
        tab.status = 'Connected';
        tab.serialBaud = baud ?? null;
        renderTabs();
        if (isActive(tab) && document.activeElement === $('serialAction')) tab.terminal.focus();
        return;
      }
      if (
        tab.status !== 'Connected' ||
        !(event.data instanceof ArrayBuffer) ||
        !event.data.byteLength ||
        event.data.byteLength > FRAME_LIMIT
      ) {
        stop('Serial protocol error');
        return;
      }
      const length = event.data.byteLength;
      if (queued + length > OUTPUT_LIMIT) {
        stop('Buffer limit reached');
        return;
      }
      queued += length;
      // xterm completes writes in order; the newest callback covers every queued write.
      tab.serialWrites = new Promise(resolve =>
        tab.terminal.write(new Uint8Array(event.data), () => {
          queued -= length;
          resolve();
        })
      );
    };
    ws.onclose = event => {
      if (!live()) return;
      const status =
        CLOSE_STATUS.get(event.reason) ||
        (tab.status === 'Connecting' ? 'Serial connection unavailable' : 'Serial connection lost');
      if (event.reason === 'revoked') {
        port = null;
        portState.invalidate();
        $('openSerial').hidden = true;
        closeTab('serial');
        notice('Serial access revoked.', true);
        void refreshSerialPort();
        return;
      }
      stop(status, false);
    };
  } catch (error) {
    if (!live()) return;
    if (error.status === 409) {
      stop('Serial selection changed');
      port = null;
      portState.invalidate();
      $('openSerial').hidden = true;
      closeTab('serial');
      notice('Serial access or enrollment changed. Select the port again.', true);
      void refreshSerialPort();
      return;
    }
    stop([401, 403, 404].includes(error.status) ? 'Serial access unavailable' : 'Serial connection unavailable');
    if ([401, 403, 404].includes(error.status)) void refreshSerialPort();
  }
}

export { samePort, serialTabAvailable, refreshSerialPort, openSerialTab, syncSerialAction, serialInput };
