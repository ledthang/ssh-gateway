import { createTerminalLayout } from './terminal-layout.mjs';
import { createTerminalFind } from './terminal-find.mjs';
import { createParserQueue } from './terminal-parser-queue.mjs';
import { trackDirectory } from './file-model.mjs';
import { draftChanged, confirmDiscardDraft } from './files.mjs';
import { $, node } from '../shared/dom.mjs';
import { state, notice, api, identity, hostFor, shell } from './state.mjs';
import { createLatest } from '../shared/latest.mjs';
import { refreshPicker, load, selectIdentity, renderSessionChildren } from './explorer.mjs';
import { renderMetrics, requestMetrics } from './telemetry.mjs';
import { openRecovery, recoveryDetails } from './recovery.mjs';
import { connectionFailure, nativeSshCommand } from './terminal-diagnostics.mjs';
import { openSerialTab, serialTabAvailable, serialInput } from './serial.mjs';
import { inspectPaste, inputChunks, MAX_PASTE_BYTES, INPUT_CHUNK_BYTES } from './terminal-paste.mjs';

const diagnostics = $('connectionDiagnostics'),
  pasteDialog = $('terminalPaste');
let pendingPaste = null;
function pasteTargetLive(target) {
  const { id, tab, ws } = target;
  return (
    state.view === 'terminal' &&
    state.current === id &&
    state.tabs.get(id) === tab &&
    tab.ws === ws &&
    tab.status === 'Connected' &&
    ws.readyState === WebSocket.OPEN &&
    tabTargetAvailable(tab)
  );
}
const terminalKeys = $('terminalKeys');
let keysTarget = null;
function updateTerminalKeys() {
  const id = state.current,
    tab = state.tabs.get(id);
  const target = tab?.sessionId || tab?.serial ? { id, tab, ws: tab.ws } : null;
  if (!target || !pasteTargetLive(target)) {
    terminalKeys.hidden = true;
    terminalKeys.replaceChildren();
    keysTarget = null;
    return;
  }
  if (keysTarget?.tab === tab && keysTarget.ws === target.ws) return;
  keysTarget = target;
  const button = (label, title, action) => {
    const element = node('button', label);
    element.type = 'button';
    element.title = title;
    element.setAttribute('aria-label', title);
    element.onclick = () => {
      if (keysTarget === target && pasteTargetLive(target) && !pasteDialog.open) action();
    };
    return element;
  };
  const key = (label, data) =>
    button(label, 'Send ' + label, () => {
      if (target.ws.bufferedAmount > MAX_PASTE_BYTES) {
        notice('Terminal input is busy. Try again.', true);
        return;
      }
      tab.terminal.input(data, true);
    });
  const copy = button('Copy selection', 'Copy terminal selection', async () => {
    const selection = tab.terminal.getSelection();
    if (!selection) {
      notice('Select terminal text to copy.');
      return;
    }
    try {
      await navigator.clipboard.writeText(selection);
      if (keysTarget === target) notice('Terminal selection copied.');
    } catch {
      if (keysTarget === target)
        notice('Clipboard unavailable. Use your device’s copy shortcut on selected text.', true);
    }
  });
  // Replace controls when the transport changes so a stale gesture cannot act on another shell.
  terminalKeys.replaceChildren(key('Esc', '\x1b'), key('Tab', '\t'), key('Ctrl+C', '\x03'), copy);
  terminalKeys.hidden = false;
}
function clearPaste() {
  pendingPaste = null;
  $('terminalPasteTarget').textContent = '';
  $('terminalPasteText').value = '';
}
function updateTerminalPaste() {
  if (pasteDialog.open && (!pendingPaste || !pasteTargetLive(pendingPaste))) {
    clearPaste();
    pasteDialog.close();
  }
}
pasteDialog.addEventListener('close', () => {
  if (!pasteDialog.open) clearPaste();
});
function sendPaste(target, text) {
  if (!pasteTargetLive(target)) return;
  if (target.ws.bufferedAmount > MAX_PASTE_BYTES) {
    notice('Terminal input is busy. Try the paste again.', true);
    return;
  }
  // xterm adds one bracketed-paste pair when the remote shell requests it.
  // Split its final input stream into frames, not into independent pastes.
  target.tab.terminal.paste(text);
}
$('terminalPasteForm').onsubmit = event => {
  event.preventDefault();
  const target = pendingPaste;
  if (event.submitter?.value === 'paste' && target && pasteTargetLive(target)) sendPaste(target, target.text);
  clearPaste();
  pasteDialog.close();
};
function handlePaste(event, id, tab) {
  event.preventDefault();
  event.stopImmediatePropagation();
  const target = { id, tab, ws: tab.ws };
  if (pasteDialog.open || !pasteTargetLive(target)) return;
  const text = event.clipboardData?.getData('text/plain');
  const info = inspectPaste(text);
  if (info.empty) return;
  if (info.error) {
    notice(info.error, true);
    return;
  }
  if (tab.serial && info.bytes > INPUT_CHUNK_BYTES) {
    notice('Serial paste limit: 4 KiB of text.', true);
    return;
  }
  if (!info.confirm) {
    sendPaste(target, text);
    return;
  }
  pendingPaste = { ...target, text };
  $('terminalPasteTarget').textContent =
    tab.label + ' (' + info.lines + (info.lines === 1 ? ' line, ' : ' lines, ') + info.bytes + ' bytes)';
  $('terminalPasteText').value = text;
  pasteDialog.showModal();
}

const details = createLatest();
let detailsTab = null;
function detailsContext() {
  const tab = state.tabs.get(state.current);
  if (state.view !== 'terminal' || !tab?.failure || !tabTargetAvailable(tab)) return null;
  const account = state.identities.find(({ id }) => id === tab.identity);
  if (!account?.enabled || !account.capabilities.includes('ssh:connect') || account.host_id !== tab.hostId) return null;
  const host = hostFor(account.host_id);
  if (!host?.enabled || host.suspended) return null;
  const command = nativeSshCommand(account, host);
  return { tab, command: tab.failure.stage !== 'host_trust' && command === tab.attemptCommand ? command : null };
}
function clearDetails() {
  details.invalidate();
  $('connectionRecovery').hidden = true;
  $('connectionTarget').textContent = '';
  $('connectionFailure').value = '';
  $('nativeSshCommand').value = '';
  $('connectionCopyStatus').textContent = '';
  $('nativeSshDetails').hidden = true;
}
function updateConnectionDetails() {
  const context = detailsContext();
  $('connectionDetails').hidden = !context;
  if (!diagnostics.open) return;
  if (!context || context.tab !== detailsTab) {
    clearDetails();
    diagnostics.close();
    return;
  }
  const { tab, command } = context;
  if (!hostFor(tab.hostId)?.recovery_available) $('connectionRecovery').hidden = true;
  $('connectionTarget').textContent = tab.label;
  $('connectionFailure').value = tab.failure.label + ': ' + tab.failure.message;
  $('nativeSshDetails').hidden = !command;
  $('nativeSshCommand').value = command || '';
}
diagnostics.addEventListener('close', () => {
  if (!diagnostics.open) {
    detailsTab = null;
    clearDetails();
  }
});
$('connectionDetails').onclick = async () => {
  const context = detailsContext();
  if (!context || diagnostics.open) return;
  detailsTab = context.tab;
  clearDetails();
  diagnostics.showModal();
  updateConnectionDetails();
  const current = details.capture();
  try {
    const recovery = await recoveryDetails(context.tab.hostId);
    if (diagnostics.open && current() && detailsContext()?.tab === context.tab)
      $('connectionRecovery').hidden = !recovery?.configured;
  } catch {
    /* Diagnostics remain usable if the optional recovery settings cannot be read. */
  }
};
$('connectionRecovery').onclick = () => {
  const context = detailsContext();
  if (!diagnostics.open || !context || context.tab !== detailsTab) return;
  diagnostics.close();
  void openRecovery(context.tab.hostId);
};
async function copyDetails(field, command = false) {
  const context = detailsContext();
  if (!diagnostics.open || !context || context.tab !== detailsTab || (command && !context.command)) {
    updateConnectionDetails();
    return;
  }
  const input = $(field),
    value = command ? context.command : context.tab.failure.label + ': ' + context.tab.failure.message;
  try {
    await navigator.clipboard.writeText(value);
    if (diagnostics.open && detailsTab === context.tab) $('connectionCopyStatus').textContent = 'Copied.';
  } catch {
    if (diagnostics.open && detailsTab === context.tab) {
      input.focus();
      input.select();
      $('connectionCopyStatus').textContent = 'Copy the selected text manually.';
    }
  }
}
$('copyConnectionFailure').onclick = () => void copyDetails('connectionFailure');
$('copyNativeSsh').onclick = () => void copyDetails('nativeSshCommand', true);

const READY_TIMEOUT_MS = 30000;
function stopDeadline(tab) {
  clearTimeout(tab.readyTimer);
  tab.readyTimer = null;
}
function failTab(tab, stage, fromGateway = false) {
  stopDeadline(tab);
  if (!tab.failure || (fromGateway && !tab.failureFromGateway)) {
    tab.failure = connectionFailure(stage);
    tab.failureFromGateway = fromGateway;
    if (
      !tab.parserQueue.write('\r\n\x1b[31m' + tab.failure.message + '\x1b[0m\r\n') &&
      state.tabs.get(state.current) === tab
    )
      notice(tab.failure.message, true);
  }
  tab.status = 'Failed';
  tab.sessionId = null;
  renderTabs();
}

function makeTabLabel(id, label) {
  const wrapper = node('div');
  wrapper.className = 'tab' + (state.current === id ? ' active' : '');
  const tab = state.tabs.get(id),
    button = node('button');
  if (tab.serial) wrapper.classList.add('serial-tab');
  button.className = 'quiet tab-label';
  const dot = node('span');
  dot.className = 'session-dot ' + tab.status.toLowerCase();
  dot.setAttribute('aria-hidden', 'true');
  const title = node('span', label);
  title.className = 'tab-title';
  const status = node('span', tab.status);
  status.className = 'tab-status';
  button.append(dot, title, status);
  button.setAttribute('aria-pressed', String(state.current === id));
  button.title = label + ' (' + tab.status + ')';
  button.addEventListener('click', () => activate(id));
  if (!tab.serial) panes.dragSource(button, id);
  const close = node('button', '×');
  close.className = 'close-tab';
  close.title = tab.serial ? 'Close serial console' : 'Close SSH session';
  close.setAttribute('aria-label', 'Close ' + label);
  close.addEventListener('click', () => closeTab(id));
  wrapper.append(button, close);
  return wrapper;
}
function renderTabs() {
  panes.render();
  $('tabs').replaceChildren();
  for (const [id, tab] of state.tabs) $('tabs').append(makeTabLabel(id, tab.label));
  $('emptyTerminal').hidden = state.tabs.size > 0;
  $('sessionCount').textContent = state.tabs.size + ' session' + (state.tabs.size === 1 ? '' : 's');
  const active = state.tabs.get(state.current),
    info = $('activeSessionInfo');
  info.textContent = active ? active.label + ' · ' + active.status : 'Disconnected';
  $('sessionPicker').hidden = !state.tabs.size;
  refreshPicker();
  renderSessionChildren();
  const strip = $('tabs'),
    selected = strip.querySelector('.active');
  if (selected) {
    const bounds = strip.getBoundingClientRect(),
      tab = selected.getBoundingClientRect();
    if (tab.left < bounds.left) strip.scrollLeft += tab.left - bounds.left;
    else if (tab.right > bounds.right) strip.scrollLeft += tab.right - bounds.right;
  }
  if (active?.serial && active.status === 'Connected') {
    const profile = node(
      'small',
      active.serialBaud ? active.serialBaud + ' baud · 8N1 · No flow control' : 'Line settings unknown'
    );
    profile.className = 'serial-line-profile';
    info.append(profile);
  }
  shell.updateSelection();
  for (const row of $('hostList').querySelectorAll('.host-row')) {
    row.querySelector('.identity-dot').classList.toggle(
      'enabled',
      [...state.tabs.values()].some(t => t.identity === Number(row.dataset.identity) && t.status === 'Connected')
    );
  }
}
function activate(id) {
  if (!state.tabs.has(id)) return;
  if (state.current !== id) {
    if (draftChanged()) {
      void confirmDiscardDraft().then(discard => discard && activate(id));
      return;
    }
    shell.closeFiles();
  }
  state.current = id;
  selectIdentity(state.tabs.get(id).identity ?? null);
  renderTabs();
  requestMetrics();
  const tab = state.tabs.get(id);
  if (state.view === 'terminal') {
    panes.fit(tab);
    tab.terminal.focus();
  }
}
function resizeTab(tab) {
  if (tab.serial || state.view !== 'terminal' || tab.ws.readyState !== WebSocket.OPEN) return;
  const { cols, rows } = tab.terminal;
  // Fit can briefly report a tiny grid while responsive panes are reflowing.
  // Do not send a resize outside the gateway's existing PTY dimensions.
  if (!Number.isInteger(cols) || !Number.isInteger(rows)) return;
  tab.ws.send(
    JSON.stringify({ type: 'resize', cols: Math.max(10, Math.min(500, cols)), rows: Math.max(5, Math.min(250, rows)) })
  );
}
function tabTargetAvailable(tab) {
  if (tab.serial) return serialTabAvailable(tab);
  const account = state.identities.find(i => i.id === tab.identity),
    host = account && hostFor(account.host_id);
  return !!(
    account?.enabled &&
    account.capabilities.includes('ssh:connect') &&
    host?.enabled &&
    !host.suspended &&
    host.id === tab.hostId &&
    host.address === tab.address &&
    host.port === tab.port &&
    account.username === tab.username
  );
}

async function connectTab(id, tab, reconnect = false) {
  stopDeadline(tab);
  const controller = new AbortController();
  tab.pendingRequest = controller;
  const attempt = Symbol('terminal attempt'),
    previous = tab.ws;
  tab.attempt = attempt;
  tab.ws = { readyState: 0, close: () => {} };
  const live = () => state.tabs.get(id) === tab && tab.attempt === attempt;
  tab.cwd = null;
  tab.cwdHandler?.dispose();
  tab.cwdHandler = null;
  try {
    previous.close();
  } catch {
    /* The old transport is already inactive. */
  }
  const { terminal } = tab;
  tab.sessionId = null;
  tab.failure = null;
  tab.failureFromGateway = false;
  tab.telemetry = null;
  tab.telemetryReceived = 0;
  tab.telemetryRequested = 0;
  tab.telemetryUnavailable = false;
  tab.status = 'Connecting';
  renderTabs();
  let draining = true;
  try {
    tab.readyTimer = setTimeout(() => {
      if (!live() || tab.status !== 'Connecting') return;
      tab.attempt = null;
      controller.abort();
      tab.ws.close();
      failTab(tab, draining ? 'parser_timeout' : 'ready_timeout');
    }, READY_TIMEOUT_MS);
    // Old writes can emit protocol replies asynchronously. Keep the socket
    // inactive until every submitted parser callback has completed.
    if (!(await tab.parserQueue.drain(controller.signal)) || !live()) return;
    if (!tabTargetAvailable(tab)) {
      closeTab(id);
      return;
    }
    if (!trackDirectory(tab, live, tab.parserQueue.write)) {
      tab.attempt = null;
      controller.abort();
      failTab(tab, 'parser_limit');
      return;
    }
    let prepared;
    if (reconnect) {
      // Inspect the alternate buffer only after the previous writes complete.
      const leaveAlternate = terminal.buffer.active.type === 'alternate' ? '\x1b[?1049l' : '';
      prepared = tab.parserQueue.write(
        leaveAlternate + '\x1b[!p\r\n[Reconnecting with a new SSH shell. Previous output is local.]\r\n'
      );
      if (state.current === id && state.view === 'terminal') terminal.focus();
    } else prepared = tab.parserQueue.write('\x1b[36mConnecting…\x1b[0m\r\n');
    if (!prepared) {
      tab.attempt = null;
      controller.abort();
      failTab(tab, 'parser_limit');
      return;
    }
    if (!(await tab.parserQueue.drain(controller.signal)) || !live()) return;
    draining = false;
    const ticket = await api(
      '/api/terminal/ticket',
      { identity_id: tab.identity, cols: terminal.cols, rows: terminal.rows },
      controller.signal
    );
    if (!live()) return;
    if (!tabTargetAvailable(tab)) {
      closeTab(id);
      return;
    }
    const protocol = location.protocol === 'https:' ? 'wss:' : 'ws:';
    const ws = new WebSocket(protocol + '//' + location.host + '/ws/terminal', ['ssh-gateway', 'sgt.' + ticket.ticket]);
    tab.ws = ws;
    let socketOpened = false;
    ws.onopen = () => {
      if (live()) {
        socketOpened = true;
        resizeTab(tab);
      }
    };
    ws.onmessage = event => {
      if (!live()) return;
      try {
        const data = JSON.parse(event.data);
        if (data.type === 'data' && ['Connecting', 'Connected'].includes(tab.status)) {
          if (!tab.parserQueue.write(data.data)) {
            // Reject rather than drop arbitrary terminal stream bytes and continue.
            tab.attempt = null;
            controller.abort();
            failTab(tab, 'parser_limit');
            ws.close();
            return;
          }
        }
        if (data.type === 'ready' && tab.status === 'Connecting') {
          if (
            !tab.parserQueue.write(
              reconnect ? '\r\n\x1b[32mConnected to a new SSH shell.\x1b[0m\r\n' : '\r\n\x1b[32mConnected.\x1b[0m\r\n'
            )
          ) {
            tab.attempt = null;
            controller.abort();
            failTab(tab, 'parser_limit');
            ws.close();
            return;
          }
          stopDeadline(tab);
          tab.sessionId = data.session_id;
          tab.status = 'Connected';
          renderTabs();
          requestMetrics();
        }
        if (data.type === 'telemetry' && tab.status === 'Connected') {
          tab.telemetry = data.metrics || null;
          tab.telemetryReceived = Date.now();
          tab.telemetryUnavailable = !!data.unavailable;
          if (state.current === id) renderMetrics();
        }
        if (data.type === 'error') failTab(tab, data.stage === 'browser' ? 'unknown' : data.stage, true);
      } catch {
        if (!tab.parserQueue.write('\r\nInvalid terminal event\r\n')) {
          tab.attempt = null;
          controller.abort();
          failTab(tab, 'parser_limit');
          ws.close();
        }
      }
    };
    ws.onclose = () => {
      if (!live()) return;
      tab.sessionId = null;
      if (tab.status === 'Connecting') failTab(tab, socketOpened ? 'unknown' : 'browser');
      else if (tab.status !== 'Failed') tab.status = 'Disconnected';
      renderTabs();
      tab.parserQueue.write('\r\n\x1b[33m[SSH disconnected]\x1b[0m\r\n');
    };
    ws.onerror = () => {
      if (live()) failTab(tab, socketOpened ? 'unknown' : 'browser');
    };
  } catch (error) {
    if (!live()) return;
    if (reconnect && (error.status === 401 || error.status === 403)) {
      closeTab(id);
      notice('Terminal access is no longer available.', true);
    } else failTab(tab, 'gateway');
  }
}

function terminalSurface(id, label, serial = false) {
  const area = node('div');
  area.className = 'terminal-instance';
  $('terminalArea').append(area);
  const terminal = new Terminal({
    cursorBlink: true,
    convertEol: false,
    scrollback: 2000,
    theme: { background: '#101212', foreground: '#e4e7e5' },
    fontSize: 13
  });
  const fit = new FitAddon.FitAddon();
  terminal.loadAddon(fit);
  terminal.open(area);
  terminal.textarea.setAttribute('aria-label', label);
  // xterm emits both browser interaction and protocol replies via onData.
  const guardInteraction = event => {
    if (event.target.closest?.('.pane-heading')) return;
    if (state.tabs.has(id) && state.current === id && state.view === 'terminal') return;
    event.preventDefault();
    event.stopImmediatePropagation();
  };
  for (const type of [
    'keydown',
    'keypress',
    'keyup',
    'beforeinput',
    'input',
    'paste',
    'compositionstart',
    'compositionupdate',
    'compositionend',
    'mousedown',
    'mouseup',
    'pointerup',
    'wheel',
    ...(serial ? ['pointerdown'] : [])
  ])
    area.addEventListener(type, guardInteraction, true);
  area.addEventListener(
    'paste',
    event => {
      const tab = state.tabs.get(id);
      if (tab) handlePaste(event, id, tab);
    },
    true
  );
  return { container: area, terminal, fit, header: panes.attach(id, area, serial) };
}
function createSerialTab(port) {
  if (state.tabs.size >= 8) return notice('Maximum eight terminal tabs', true);
  const id = 'serial',
    label = 'Serial / ' + port.label;
  const tab = {
    ...terminalSurface(id, label, true),
    serial: port,
    label,
    status: 'Disconnected',
    ws: { readyState: WebSocket.CLOSED, close: () => {} }
  };
  tab.terminal.onData(data => serialInput(tab, data));
  tab.terminal.onBinary(data => serialInput(tab, data, true));
  state.tabs.set(id, tab);
  activate(id);
  $('serialAction').focus();
}
function openWorkspaceSerial(expected) {
  openSerialTab(createSerialTab, expected);
}
$('openSerial').onclick = () => openWorkspaceSerial();

function createTab() {
  try {
    const user = identity(),
      host = hostFor(user.host_id);
    if (!host?.enabled || host.suspended || state.role === 'viewer') throw Error('SSH account unavailable');
    if (state.tabs.size >= 8) throw Error('Maximum eight terminal tabs');
    shell.showView('terminal');
    const id = String(Date.now()) + '-' + String(Math.random());
    const baseLabel = host.name + ' / ' + user.username;
    const used = new Set([...state.tabs.values()].filter(t => t.identity === user.id).map(t => t.sessionNumber));
    let sessionNumber = 1;
    while (used.has(sessionNumber)) sessionNumber++;
    const label = baseLabel + (sessionNumber > 1 ? ' #' + sessionNumber : '');
    const tab = {
      ...terminalSurface(id, label),
      sessionNumber,
      identity: user.id,
      hostId: host.id,
      address: host.address,
      port: host.port,
      username: user.username,
      attemptCommand: nativeSshCommand(user, host),
      label,
      status: 'Connecting',
      ws: { readyState: 0, close: () => {} }
    };
    const { terminal } = tab;
    tab.parserQueue = createParserQueue(terminal);
    const connected = () =>
      state.tabs.get(id) === tab && tab.status === 'Connected' && tab.ws.readyState === WebSocket.OPEN;
    terminal.onData(data => {
      if (!connected()) return;
      const ws = tab.ws;
      for (const chunk of inputChunks(data)) {
        if (tab.ws !== ws || !connected()) break;
        ws.send(JSON.stringify({ type: 'input', data: chunk }));
      }
    });
    terminal.onResize(() => {
      resizeTab(tab);
      find.changed(tab);
    });
    terminal.onWriteParsed(() => find.changed(tab));
    state.tabs.set(id, tab);
    activate(id);
    void connectTab(id, tab);
  } catch (error) {
    notice(error.message, true);
  }
}

async function reconnectActive() {
  const id = state.current,
    tab = state.tabs.get(id);
  if (
    state.view !== 'terminal' ||
    !tab ||
    tab.serial ||
    tab.checkingAccess ||
    !['Failed', 'Disconnected'].includes(tab.status)
  )
    return;
  tab.checkingAccess = true;
  shell.updateSelection();
  try {
    const controller = new AbortController();
    tab.pendingRequest = controller;
    const timer = setTimeout(() => controller.abort(), READY_TIMEOUT_MS);
    try {
      await load({ signal: controller.signal });
    } finally {
      clearTimeout(timer);
    }
    if (state.tabs.get(id) !== tab) {
      notice('Connection settings or access changed. Select an available SSH account.', true);
      return;
    }
    if (state.current !== id || state.view !== 'terminal') return;
    if (!tabTargetAvailable(tab)) {
      closeTab(id);
      return;
    }
    await connectTab(id, tab, true);
  } catch {
    if (state.tabs.get(id) === tab) notice('Could not verify access to reconnect. Try again.', true);
  } finally {
    tab.checkingAccess = false;
    shell.updateSelection();
  }
}
function closeTab(id) {
  const tab = state.tabs.get(id);
  if (!tab) return;
  find.clear(tab);
  const wasActive = state.current === id;
  state.tabs.delete(id);
  stopDeadline(tab);
  tab.pendingRequest?.abort();
  tab.parserQueue?.dispose();
  tab.cwdHandler?.dispose();
  try {
    tab.cancelSerial?.();
    tab.ws.close();
  } catch {}
  panes.detach(tab);
  tab.terminal.dispose();
  tab.container.remove();
  if (wasActive) {
    state.current = null;
    state.selected = null;
    shell.closeFiles();
    selectIdentity(null);
    if (state.tabs.size) activate(panes.next());
    else renderTabs();
  } else renderTabs();
}

const panes = createTerminalLayout({ state, activate, resizeTab });
const find = createTerminalFind({ state, available: tabTargetAvailable });
function updateTerminalFind() {
  find.sync();
}

export {
  activate,
  createTab,
  openWorkspaceSerial,
  closeTab,
  renderTabs,
  updateConnectionDetails,
  updateTerminalPaste,
  updateTerminalKeys,
  updateTerminalFind,
  tabTargetAvailable,
  reconnectActive
};
