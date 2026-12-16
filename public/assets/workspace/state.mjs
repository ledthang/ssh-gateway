import { $ } from '../shared/dom.mjs';
import { GatewayAuth } from '../shared/auth.mjs';

const state = {
  hosts: [],
  identities: [],
  selected: null,
  tabs: new Map(),
  current: null,
  view: 'terminal',
  role: null,
  collapsed: new Set(),
  collapsedHosts: new Set(),
  collapsedAll: false,
  browseSequence: 0,
  fileSelection: null,
  filesOpen: false,
  fileSession: null
};
function notice(message, error = false) {
  $('toast').textContent = String(message || 'Ready');
  $('toast').classList.toggle('error', error);
  $('toast').title = $('toast').textContent;
}
async function api(endpoint, payload, signal) {
  return GatewayAuth.request(endpoint, payload, signal);
}
function identity() {
  const id = state.selected;
  const entry = state.identities.find(i => i.id === id);
  if (!entry || !entry.enabled || !entry.capabilities.includes('ssh:connect'))
    throw Error('Select an enabled SSH account with terminal access');
  return entry;
}
function hasCapability(id, permission) {
  return !!state.identities.find(i => i.id === id)?.capabilities.includes(permission);
}
function hostFor(id) {
  return state.hosts.find(h => h.id === id);
}

export { state, notice, api, identity, hostFor, hasCapability };
