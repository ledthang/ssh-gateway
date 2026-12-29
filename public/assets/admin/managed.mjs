import { $ } from '../shared/dom.mjs';
import { UI } from '../shared/dialog.mjs';
import { adminState, setupDialog, notify, api } from './state.mjs';
import { editorData, closeEditor } from './editors.mjs';
import { button } from './tables.mjs';
import { action, refresh } from './resources.mjs';

let setup = null,
  setupBusy = false;
function keyMethod() {
  const mounted = $('keyMethod').value === 'mounted',
    input = $('mountedKey').querySelector('input');
  $('mountedKey').hidden = !mounted;
  input.disabled = !mounted;
  input.required = mounted;
  $('addIdentity').textContent = mounted ? 'Add account' : 'Generate key';
}
$('keyMethod').addEventListener('change', keyMethod);
keyMethod();
const managedCall = (action, payload) => api('/api/managed-ssh/' + action, payload);
function setupMessage(message, error = false) {
  $('setupStatus').textContent = message;
  $('setupStatus').classList.toggle('setup-error', error);
}
function displaySetup(value) {
  closeEditor();
  setup = value;
  $('sshSetup').hidden = false;
  if (!setupDialog.open) setupDialog.showModal();
  $('setupTitle').textContent =
    (value.rotating ? 'Rotate key: ' : 'Set up ') + value.username + '@' + value.address + ':' + value.port;
  $('installCommand').value = value.install_command;
  $('pinStep').hidden = value.pinned;
  $('pinDone').hidden = !value.pinned;
  $('pinnedFingerprint').textContent = value.pinned
    ? 'Pinned host key: ' + value.pinned_fingerprint
    : 'Host key not pinned';
  $('testSSH').disabled = !value.pinned;
  $('activateSSH').disabled = !value.verified || !value.pinned;
  $('activateSSH').textContent = value.rotating ? 'Finish rotation' : 'Activate account';
  $('hostFingerprint').value = '';
  $('scanResult').textContent = '';
  setupMessage(value.verified ? 'Connection test passed.' : '');
  $('sshSetup').scrollIntoView({ block: 'nearest' });
}
async function task(button, fn) {
  if (setupBusy) return;
  setupBusy = true;
  adminState.editorBusy = true;
  button.disabled = true;
  notify('');
  try {
    await fn();
  } catch (e) {
    if (setup) setupMessage(e.message, true);
    else notify(e.message, true);
  } finally {
    setupBusy = false;
    adminState.editorBusy = false;
    button.disabled = false;
    if (setup) {
      $('testSSH').disabled = !setup.pinned;
      $('activateSSH').disabled = !setup.verified || !setup.pinned;
    }
  }
}
async function copyText(value, field = $('installCommand')) {
  try {
    await navigator.clipboard.writeText(value);
    setupMessage('Copied.');
  } catch {
    field.focus();
    field.select();
    setupMessage('Clipboard unavailable; select and copy the command manually.');
  }
}
$('copyInstall').onclick = () => setup && copyText(setup.install_command);
$('copyVerifyHost').onclick = () => setup && copyText($('verifyHostCommand').value, $('verifyHostCommand'));
$('copyPublic').onclick = async () => {
  if (!setup) return;
  try {
    await navigator.clipboard.writeText(setup.public_key);
    setupMessage('Public key copied.');
  } catch {
    await UI.publicText(setup.public_key);
  }
};
function closeSetup() {
  setup = null;
  $('sshSetup').hidden = true;
  if (setupDialog.open) setupDialog.close();
}
$('setupClose').onclick = () => {
  if (!setupBusy) closeSetup();
};
setupDialog.addEventListener('cancel', e => {
  e.preventDefault();
  if (!setupBusy) closeSetup();
});
$('identityForm').addEventListener('submit', async e => {
  e.preventDefault();
  const data = editorData(e.target);
  data.host_id = Number(data.host_id);
  if (data.method === 'mounted') {
    delete data.method;
    if (adminState.editorBusy) return;
    adminState.editorBusy = true;
    try {
      return await action('/api/identities', data);
    } finally {
      adminState.editorBusy = false;
    }
  }
  await task($('addIdentity'), async () => {
    displaySetup(await managedCall('generate', { host_id: data.host_id, username: data.username }));
    await refresh();
  });
});
$('scanHost').onclick = () =>
  task($('scanHost'), async () => {
    const result = await managedCall('scan', { id: setup.id });
    $('scanResult').textContent = result.keys.map(k => k.type + ' ' + k.fingerprint).join('\n');
    setupMessage('Compare against your trusted session.');
  });
$('pinHost').onclick = () =>
  task($('pinHost'), async () => {
    displaySetup(await managedCall('pin', { id: setup.id, fingerprint: $('hostFingerprint').value.trim() }));
    setupMessage('Host key pinned. Install the public key, then test.');
  });
$('testSSH').onclick = () =>
  task($('testSSH'), async () => {
    setup.verified = false;
    $('activateSSH').disabled = true;
    setupMessage('Testing SSH connection…');
    displaySetup(await managedCall('test', { id: setup.id }));
    setupMessage('Connection test passed.');
  });
$('activateSSH').onclick = () =>
  task($('activateSSH'), async () => {
    const rotating = setup.rotating;
    if (
      !rotating &&
      !(await UI.confirm(
        'Activate account?',
        'This enables the SSH host and account. Existing user and agent permissions still apply.'
      ))
    )
      return;
    setup.verified = false;
    $('activateSSH').disabled = true;
    const result = await managedCall('activate', { id: setup.id, enable_host: !rotating });
    closeSetup();
    await refresh();
    notify(
      rotating
        ? 'Key rotated. Remove the old public key from the remote authorized_keys.'
        : 'SSH account activated. Open Workspace to connect.'
    );
    if (result.retired_public_key)
      await UI.publicText(
        result.retired_public_key,
        'Retired public key',
        'Remove this exact public-key line from the remote account’s authorized_keys file. The old local private key has been removed.'
      );
  });
async function managedAction(action, id, button) {
  await task(button, async () => {
    if (action === 'revoke' || action === 'cancel-rotation') {
      if (
        !(await UI.confirm(
          action === 'revoke' ? 'Revoke managed SSH key?' : 'Cancel key rotation?',
          'Remove the displayed public key from the remote authorized_keys too.'
        ))
      )
        return;
      const result = await managedCall(action, { id });
      closeSetup();
      await refresh();
      await UI.publicText(
        [result.public_key, result.pending_public_key].filter(Boolean).join('\n'),
        'Remove remote authorization',
        'Remove these exact public-key lines from the remote account’s authorized_keys file.'
      );
      notify('Local private key removed. Remove the remote authorization separately.');
    } else displaySetup(await managedCall(action, { id }));
    await refresh();
  });
}

export { keyMethod, managedAction };
