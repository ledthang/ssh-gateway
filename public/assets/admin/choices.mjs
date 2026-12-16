import { $ } from '../shared/dom.mjs';
import { UI } from '../shared/dialog.mjs';
import { adminState } from './state.mjs';
import { agentLabel } from './navigation.mjs';
import { form } from './editors.mjs';

function choose(formId, name, items, label, placeholder) {
  const old = $(formId).elements.namedItem(name),
    selected = old.value;
  let select = old;
  if (old.tagName !== 'SELECT') {
    select = document.createElement('select');
    select.name = name;
    select.required = true;
    select.setAttribute('aria-label', placeholder);
    old.replaceWith(select);
  }
  select.replaceChildren(new Option(placeholder, ''));
  for (const item of items) select.add(new Option(label(item), String(item.id)));
  if ([...select.options].some(o => o.value === selected)) select.value = selected;
}
const accountType = (kind, role) =>
  role === 'viewer'
    ? 'Restricted (legacy)'
    : kind === 'service'
      ? 'Service account'
      : role === 'admin'
        ? 'Administrator'
        : 'User';
const identityLabel = i =>
  (adminState.latestState.hosts.find(h => h.id === i.host_id)?.name || 'Host') + ' / ' + i.username;
export function leaseChoices(agentId, identityId) {
  const { grants, identities } = adminState.latestState;
  const eligible = new Set(
    grants.filter(g => g.agent_id === Number(agentId) && g.effective_mode === 'temporary').map(g => g.identity_id)
  );
  choose(
    'leaseForm',
    'identity_id',
    identities.filter(i => eligible.has(i.id) && (!identityId || i.id === Number(identityId))),
    identityLabel,
    'Choose SSH account'
  );
}
function refreshChoices() {
  choose('identityForm', 'host_id', adminState.latestState.hosts, h => h.name + ' · ' + h.address, 'Choose host');
  for (const f of ['grantForm', 'leaseForm']) {
    choose(f, 'agent_id', adminState.latestState.agents, agentLabel, 'Choose API key');
    if (f === 'grantForm')
      choose(f, 'identity_id', adminState.latestState.identities, identityLabel, 'Choose SSH account');
    else leaseChoices($(f).elements.namedItem('agent_id').value, JSON.parse($(f).dataset.context || '{}').identity_id);
  }
  updateGrantOptions();
  choose('membershipForm', 'user_id', adminState.latestUsers, u => u.username, 'Choose user');
  choose('membershipForm', 'group_id', adminState.latestGroups, g => g.name, 'Choose group');
  choose(
    'apiKeyForm',
    'user_id',
    adminState.latestUsers,
    u => u.username + ' · ' + accountType(u.kind, u.role),
    'Choose key owner'
  );
  updateOwnerScopes();
}
function updateGrantOptions() {
  const form = $('grantForm'),
    identity = adminState.latestState.identities.find(
      i => i.id === Number(form.elements.namedItem('identity_id').value)
    );
  const mode = form.elements.namedItem('mode'),
    standing = [...mode.options].find(o => o.value === 'standing');
  standing.disabled =
    !identity ||
    identity.username === 'root' ||
    !identity.enabled ||
    !adminState.latestState.hosts.find(h => h.id === identity.host_id)?.enabled;
  if (standing.disabled && mode.value === 'standing') mode.value = 'temporary';
}
$('leaseForm').addEventListener('change', e => {
  if (e.target.name === 'agent_id') {
    leaseChoices(e.target.value);
    $('leaseForm').elements.namedItem('identity_id').value = '';
  }
});
$('grantForm').addEventListener('change', e => {
  if (e.target.name === 'identity_id') updateGrantOptions();
});
function updateOwnerScopes() {
  const id = Number($('apiKeyForm').elements.namedItem('user_id').value);
  const owner = adminState.latestUsers.find(u => u.id === id);
  UI.scopes($('apiKeyForm'), UI.scopeList(owner?.role || 'viewer'));
}
$('apiKeyForm').addEventListener('change', e => {
  if (e.target.name === 'user_id') {
    updateOwnerScopes();
  }
});

export { choose, accountType, identityLabel, refreshChoices, updateGrantOptions, updateOwnerScopes };
