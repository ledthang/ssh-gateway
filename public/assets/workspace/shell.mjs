import { $, node } from '../shared/dom.mjs';
import { state, hostFor, hasCapability } from './state.mjs';
import { renderMetrics } from './telemetry.mjs';
import {
  activate,
  updateConnectionDetails,
  updateTerminalPaste,
  updateTerminalKeys,
  updateTerminalFind,
  reconnectActive
} from './terminal.mjs';
import { browse, resetFilePane, updateFileControls } from './files.mjs';
import { syncSerialAction } from './serial.mjs';
import { updateRecovery } from './recovery.mjs';
import { refreshMyKeys } from './account.mjs';

function showView(view) {
  state.view = view === 'account' ? 'account' : 'terminal';
  document.querySelector('.app').classList.toggle('account-view', state.view === 'account');
  $('workspace').hidden = state.view === 'account';
  document.querySelector('[data-pane=account]').hidden = state.view !== 'account';
  document.querySelector('.account-menu').open = false;
  if (state.view === 'account') {
    closeFiles();
    void refreshMyKeys();
  } else if (state.current) requestAnimationFrame(() => activate(state.current));
  updateSelection();
}
$('accountButton').onclick = () => showView('account');
$('backWorkspace').onclick = () => showView('terminal');
function connectedTab() {
  const tab = state.tabs.get(state.current);
  return !tab?.serial && tab?.status === 'Connected' && tab.sessionId && tab.ws.readyState === WebSocket.OPEN
    ? tab
    : null;
}
const narrow = window.matchMedia('(max-width:760px)');
let autoCollapsed = false;
function setExplorer(open) {
  document.querySelector('.app').classList.toggle('explorer-hidden', !open);
  $('toggleExplorer').setAttribute('aria-label', open ? 'Hide connections' : 'Show connections');
  $('toggleExplorer').setAttribute('aria-expanded', String(open));
}
$('toggleExplorer').onclick = () => {
  autoCollapsed = false;
  setExplorer($('toggleExplorer').getAttribute('aria-expanded') !== 'true');
};
function fitExplorer() {
  if (state.filesOpen && narrow.matches) {
    if ($('toggleExplorer').getAttribute('aria-expanded') === 'true') {
      autoCollapsed = true;
      setExplorer(false);
    }
  } else if (autoCollapsed) {
    autoCollapsed = false;
    setExplorer(true);
  }
}
narrow.addEventListener('change', fitExplorer);
function closeFiles() {
  state.filesOpen = false;
  fitExplorer();
  state.fileSession = null;
  state.browseSequence++;
  resetFilePane();
  $('uploadFile').value = '';
  $('remoteDir').value = '.';
  $('files').replaceChildren(node('p', 'Connect to a host to browse files.'));
  document.querySelector('[data-pane=files]').hidden = true;
  $('splitHandle').hidden = true;
  $('workSplit').classList.remove('split-open');
  $('toggleFiles').setAttribute('aria-pressed', 'false');
}
function updateSelection() {
  const tab = connectedTab(),
    available = !!tab && state.view === 'terminal',
    filesAvailable = available && hasCapability(tab.identity, 'sftp:read');
  if (!filesAvailable || (state.fileSession && state.fileSession !== tab.sessionId)) {
    if (state.filesOpen || state.fileSession) closeFiles();
  }
  const active = state.tabs.get(state.current);
  $('workspace').classList.toggle('serial-selected', !!active?.serial);
  $('toggleFiles').hidden = !!active?.serial;
  $('toggleFiles').disabled = !filesAvailable;
  updateFileControls();
  $('fileConnection').textContent = tab?.label || 'No connected session';
  const i = state.identities.find(i => i.id === active?.identity),
    h = i && hostFor(i.host_id);
  $('sessionEndpoint').textContent = available && h ? h.address + ':' + h.port : '';
  syncSerialAction();
  $('reconnect').hidden = !active || active.serial || !['Failed', 'Disconnected'].includes(active.status);
  $('reconnect').disabled = !!active?.checkingAccess;
  updateConnectionDetails();
  updateTerminalPaste();
  updateTerminalKeys();
  updateTerminalFind();
  updateRecovery();
  renderMetrics();
}
$('toggleFiles').onclick = () => {
  const tab = connectedTab();
  if (!tab || !hasCapability(tab.identity, 'sftp:read')) return;
  if (state.filesOpen) closeFiles();
  else {
    state.filesOpen = true;
    fitExplorer();
    state.fileSession = tab.sessionId;
    document.querySelector('[data-pane=files]').hidden = false;
    $('splitHandle').hidden = false;
    $('workSplit').classList.add('split-open');
    $('toggleFiles').setAttribute('aria-pressed', 'true');
    void browse();
  }
  updateSelection();
};
$('reconnect').onclick = () => void reconnectActive();
let fileWidth = 40;
function resizeSplit(value) {
  fileWidth = Math.max(25, Math.min(65, Math.round(value)));
  $('workSplit').style.setProperty('--file-width', fileWidth + '%');
  $('splitHandle').setAttribute('aria-valuenow', String(fileWidth));
}
$('splitHandle').addEventListener('keydown', e => {
  if (e.key === 'ArrowLeft' || e.key === 'ArrowRight') {
    e.preventDefault();
    resizeSplit(fileWidth + (e.key === 'ArrowLeft' ? 5 : -5));
  }
});
$('splitHandle').addEventListener('pointerdown', e => {
  if (e.button !== 0) return;
  e.preventDefault();
  $('splitHandle').setPointerCapture(e.pointerId);
});
$('splitHandle').addEventListener('pointermove', e => {
  if (!$('splitHandle').hasPointerCapture(e.pointerId)) return;
  const r = $('workSplit').getBoundingClientRect();
  if (r.width) resizeSplit((100 * (r.right - e.clientX)) / r.width);
});

export { showView, connectedTab, closeFiles, updateSelection };
