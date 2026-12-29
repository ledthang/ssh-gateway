import { $ } from '../shared/dom.mjs';
import { adminState, editor, setupDialog, rowDialog, api } from './state.mjs';
import { button, section } from './tables.mjs';
import { leaseChoices, refreshChoices, updateGrantOptions, updateOwnerScopes } from './choices.mjs';
import { action } from './resources.mjs';
import { keyMethod } from './managed.mjs';

const forms = {
  hostForm: ['Add host', 'Enter a reachable SSH address and port.'],
  identityForm: ['Add SSH account', 'Generate a dedicated key or select an existing mounted private key.'],
  userForm: ['Create user', 'Choose an account type.'],
  groupForm: ['Create group', 'Create a group for shared permissions.'],
  membershipForm: ['Manage membership', 'Add or remove a user from a group.'],
  apiKeyForm: ['Create API key', 'Choose the owner, expiration and minimum required scopes.'],
  grantForm: [
    'Execution policy',
    'Temporary access requires a lease. Standing access is unavailable for root. Configuring access does not approve commands. The current host owner must independently approve each command once and cannot approve their own request.'
  ],
  leaseForm: ['Create access lease', 'Choose the API key, SSH account and duration.']
};
function editorData(form) {
  return { ...Object.fromEntries(new FormData(form)), ...JSON.parse(form.dataset.context || '{}') };
}
const fieldNames = {
  name: 'Name',
  description: 'Description',
  agent_id: 'API key',
  identity_id: 'SSH account',
  enabled: 'Permission',
  mode: 'Access mode',
  minutes: 'Duration (minutes)',
  user_id: 'User',
  group_id: 'Group',
  subject_type: 'Subject type',
  subject_id: 'User or group'
};
function closeEditor() {
  if (editor.open) editor.close();
  if (adminState.editorForm) {
    $('formStore').append(adminState.editorForm);
    adminState.editorForm = null;
  }
  adminState.editorBusy = false;
}
$('editorClose').onclick = () => {
  if (!adminState.editorBusy) closeEditor();
};
editor.addEventListener('cancel', e => {
  e.preventDefault();
  if (!adminState.editorBusy) closeEditor();
});
editor.addEventListener('close', () => {
  if (!editor.open && adminState.editorForm) {
    $('formStore').append(adminState.editorForm);
    adminState.editorForm = null;
  }
});
$('rowClose').onclick = () => rowDialog.close();
function openEditor(id, initial = {}) {
  if (editor.open || setupDialog.open || rowDialog.open) return;
  adminState.editorForm = $(id);
  for (const field of adminState.editorForm.querySelectorAll('[data-context-locked]')) {
    field.disabled = false;
    delete field.dataset.contextLocked;
  }
  adminState.editorForm.dataset.context = '{}';
  adminState.editorForm.reset();
  $('editorBody').append(adminState.editorForm);
  if (id === 'identityForm') keyMethod();
  $('editorTitle').textContent = forms[id][0];
  $('editorDescription').textContent = forms[id][1];
  $('editorError').hidden = true;
  if (id === 'leaseForm') leaseChoices(initial.agent_id, initial.identity_id);
  const context = {};
  const lockable = new Set(['agent_id', 'host_id', 'user_id', 'group_id', 'subject_type', 'subject_id', 'identity_id']);
  for (const [name, value] of Object.entries(initial)) {
    const field = adminState.editorForm.elements.namedItem(name);
    if (field) {
      field.value = String(value);
      if (lockable.has(name) && value !== null && value !== '') {
        field.disabled = true;
        field.dataset.contextLocked = 'true';
        context[name] = String(value);
      }
    }
  }
  adminState.editorForm.dataset.context = JSON.stringify(context);
  if (id === 'apiKeyForm') updateOwnerScopes();
  if (id === 'userForm') $('userForm').elements.namedItem('account_type').dispatchEvent(new Event('change'));
  if (id === 'grantForm') updateGrantOptions();
  editor.showModal();
}
function form(id, route, convert) {
  $(id).addEventListener('submit', async e => {
    e.preventDefault();
    if (id === 'leaseForm' && !e.target.elements.namedItem('identity_id').value) {
      $('editorError').textContent = 'Access changed. Refresh and select an eligible SSH account again.';
      $('editorError').hidden = false;
      return;
    }
    const d = editorData(e.target);
    for (const key of convert.numbers || []) d[key] = Number(d[key]);
    for (const key of convert.booleans || []) d[key] = d[key] === 'true';
    const submit = e.target.querySelector('button[type=submit],button:not([type])');
    if (submit.disabled) return;
    submit.disabled = true;
    adminState.editorBusy = true;
    try {
      await action(route, d);
    } finally {
      submit.disabled = false;
      adminState.editorBusy = false;
    }
  });
}
function initEditors() {
  for (const id of Object.keys(forms)) {
    const form = $(id);
    $('formStore').append(form);
    for (const input of Array.from(form.querySelectorAll(':scope > input, :scope > select'))) {
      const label = document.createElement('label');
      label.className = 'field';
      label.textContent =
        input.name === 'enabled' && id === 'membershipForm'
          ? 'Membership action'
          : fieldNames[input.name] || input.name;
      input.replaceWith(label);
      label.append(input);
    }
  }

  setupDialog.append($('sshSetup'));
  for (const pane of document.querySelectorAll('section[data-admin-pane]'))
    if (!['console', 'reviewer', 'transfers'].includes(pane.dataset.adminPane)) pane.remove();
  form('hostForm', '/api/hosts', { numbers: ['port'] });
  form('grantForm', '/api/grants', { numbers: ['agent_id', 'identity_id'] });
  form('leaseForm', '/api/leases', { numbers: ['agent_id', 'identity_id', 'minutes'] });
}

export { editorData, closeEditor, openEditor, form, initEditors };
