import { $, node, capabilityLabels as labels } from '../shared/dom.mjs';
import { UI } from '../shared/dialog.mjs';
import { api, notice } from './state.mjs';

const dialog = $('hostSettings'),
  form = $('hostShareForm'),
  recoveryForm = $('recoveryForm'),
  recoverySettings = $('recoverySettings');
let context = null;
const editor = $('shareEditor');
const account = $('shareAccount'),
  recipient = $('shareRecipient');
function selected() {
  const [subject_type, subject_id] = recipient.value.split(':');
  return { identity_id: Number(account.value), subject_type, subject_id: Number(subject_id) };
}
function error(message) {
  $('hostSettingsStatus').textContent = message || '';
}
function options(select, items) {
  select.replaceChildren(...items.map(([value, name]) => new Option(name, String(value))));
}
function sync() {
  if (!context) return;
  const key = selected(),
    grant = context.data.grants.find(
      g => g.identity_id === key.identity_id && g.subject_type === key.subject_type && g.subject_id === key.subject_id
    );
  for (const [permission, , bit] of labels)
    form.querySelector('input[value="' + permission + '"]').checked = !!(grant?.capabilities & bit);
}
const credentials = node('section');
dialog.querySelector('h3').before(credentials);
credentials.style.overflowWrap = 'anywhere';
function credentialPanel(current, key = null) {
  const data = current.data;
  credentials.replaceChildren(node('h3', 'SSH credentials'));
  function action(label, run, parent = credentials) {
    const button = node('button', label);
    button.type = 'button';
    button.disabled = current.busy;
    parent.append(button, document.createTextNode(' '));
    button.onclick = async () => {
      if (context !== current || current.busy) return;
      busy(true);
      error('');
      try {
        await run();
      } catch (e) {
        if (context === current) error(e.message);
      } finally {
        if (context === current && dialog.open) busy(false);
      }
    };
  }
  async function call(operation, payload) {
    if (context !== current || !dialog.open) return;
    const result = await api('/api/managed-ssh/' + operation, payload);
    if (context !== current || !dialog.open) return;
    if (operation === 'scan') {
      error(result.keys.map(k => k.type + ' ' + k.fingerprint).join(' · '));
      return;
    }
    if (operation === 'details') {
      credentialPanel(current, result);
      return;
    }
    const retired =
      operation === 'revoke' || operation === 'cancel-rotation'
        ? [result.public_key, result.pending_public_key]
        : [result.retired_public_key];
    if (retired.some(Boolean))
      await UI.publicText(
        retired.filter(Boolean).join('\n'),
        'Remove retired public keys',
        'Remove these keys from authorized_keys on the remote account.'
      );
    if (context !== current || !(await fetchSettings(current))) return;
    if (result.install_command) credentialPanel(current, result);
    else error('SSH account updated.');
    await current.refresh();
  }
  if (!key) {
    if (data.retirements?.length) {
      credentials.append(node('h4', 'Pending key cleanup'));
      credentials.append(
        node('p', 'Remove retired keys on the remote account. The gateway cannot verify remote removal.')
      );
      for (const receipt of data.retirements) {
        const row = node('div');
        row.className = 'host-share-row';
        const info = node('div');
        info.className = 'grow';
        info.append(
          node('strong', receipt.username + ' @ ' + receipt.address + ':' + receipt.port),
          node('span', receipt.fingerprint + ' · ' + receipt.reason),
          node(
            'span',
            (receipt.local_removed_at ? 'Local private key removed' : 'Local cleanup pending') +
              ' · ' +
              (receipt.remote_confirmed_at ? 'Remote removal confirmed' : 'Remote removal pending')
          )
        );
        const actions = node('div');
        row.append(info, actions);
        credentials.append(row);
        action(
          'Public key',
          () =>
            UI.publicText(
              receipt.public_key,
              'Retired public key',
              'Remove this exact key from the recorded remote account.'
            ),
          actions
        );
        if (!receipt.local_removed_at)
          action(
            'Retry local cleanup',
            async () => {
              const result = await api('/api/managed-ssh/retry-retirement', { host_id: current.host, id: receipt.id });
              if (await fetchSettings(current))
                error(result.ok ? 'Local cleanup completed.' : 'Local cleanup still pending. Check storage and retry.');
            },
            actions
          );
        if (!receipt.remote_confirmed_at)
          action(
            'Confirm remote removal',
            async () => {
              if (
                !(await UI.confirm(
                  'Confirm remote key removal?',
                  `Confirm only after removing this exact public key from ${receipt.username} @ ${receipt.address}:${receipt.port}.`
                ))
              )
                return;
              if (context !== current || !dialog.open) return;
              await api('/api/managed-ssh/ack-retirement', { host_id: current.host, id: receipt.id, confirm: true });
              if (await fetchSettings(current)) error('Remote removal acknowledged.');
            },
            actions
          );
      }
    }
    if (data.enrollment) credentials.append(node('p', 'Approved SSH account: ' + data.enrollment.username));
    if (!data.enrollment || !data.identities.length)
      action('Generate SSH key', async () => {
        const username =
          data.enrollment?.username ||
          (await UI.input('Add SSH account', 'Enter the remote SSH username for ' + data.host.name + '.'));
        if (username) await call('generate', { host_id: current.host, username });
      });
    for (const i of data.identities) action('Manage key for ' + i.username, () => call('details', { id: i.id }));
    return;
  }
  const id = key.id;
  credentials.append(node('p', key.username + ' · ' + (key.rotating ? 'Rotating' : key.status)));
  action('Back to accounts', () => credentialPanel(current));
  function confirmed(label, operation, info) {
    action(label, async () => {
      if (await UI.confirm(label + ' for ' + key.username + '?', info)) await call(operation, { id });
    });
  }
  if (key.status === 'revoked') {
    confirmed('Regenerate key', 'regenerate', 'Install the replacement public key before activating this account.');
    return;
  }
  action('Public key', () => UI.publicText(key.public_key));
  if (key.status === 'active' && !key.rotating)
    confirmed('Rotate key', 'rotate', 'The current key stays active while you test the new key.');
  else {
    action('Installation command', () =>
      UI.publicText(key.install_command, 'Install public key', 'Run this command as the remote SSH user.')
    );
    if (key.rotating)
      confirmed('Cancel rotation', 'cancel-rotation', 'Discard the pending key and retain the active key.');
    if (!key.pinned) {
      action('Scan host keys', () => call('scan', { id }));
      action('Pin fingerprint', async () => {
        const fingerprint = await UI.input(
          'Verify host key',
          'Enter the SHA256 fingerprint verified through a separate trusted channel.'
        );
        if (fingerprint) await call('pin', { id, fingerprint });
      });
    } else {
      credentials.append(node('p', 'Pinned ' + key.pinned_fingerprint));
      action('Test connection', () => call('test', { id }));
      if (key.verified)
        action(key.rotating ? 'Finish rotation' : 'Activate account', async () => {
          const enable_host = !key.rotating && !data.host.enabled;
          if (
            await UI.confirm(
              'Activate key for ' + key.username + '?',
              enable_host ? 'This also enables the host.' : 'Use the tested key for future connections.'
            )
          )
            await call('activate', { id, enable_host });
        });
    }
  }
  confirmed('Revoke key', 'revoke', 'Disable this account and revoke its active and pending keys.');
}
function render(data) {
  credentialPanel(context);
  const recovery = data.recovery;
  recoverySettings.hidden = !recovery;
  if (recovery) {
    for (const [kind, id] of [
      ['kvm', 'recoveryKvm'],
      ['hypervisor', 'recoveryHypervisor']
    ]) {
      $(id + 'Row').hidden = !recovery.available.includes(kind);
      $(id).checked = recovery[kind];
    }
    $('recoverySerialNote').hidden = !recovery.available.includes('serial');
    $('recoveryNoConsoles').hidden = !!recovery.available.length;
    $('recoveryNotes').value = recovery.notes;
    $('recoveryShared').checked = recovery.shared;
  }
  const priorAccount = account.value,
    priorRecipient = recipient.value;
  $('hostSettingsTitle').textContent = data.host.name + ' — Host Settings';
  $('hostSettingsOwner').textContent = 'Owner: ' + data.host.owner_name;
  $('hostSettingsAddress').textContent =
    data.host.address +
    ':' +
    data.host.port +
    (data.host.suspended ? ' · Suspended' : data.host.enabled ? '' : ' · Draft / disabled');
  options(
    account,
    data.identities.map(i => [i.id, i.username])
  );
  options(recipient, [
    ...data.users.map(u => ['user:' + u.id, u.username + (u.kind === 'service' ? ' (service account)' : '')]),
    ...data.groups.map(g => ['group:' + g.id, g.name + ' (group)'])
  ]);
  if ([...account.options].some(o => o.value === priorAccount)) account.value = priorAccount;
  if ([...recipient.options].some(o => o.value === priorRecipient)) recipient.value = priorRecipient;
  editor.hidden = !data.identities.length || !recipient.options.length;
  const root = $('hostShareRows');
  root.replaceChildren();
  if (!data.identities.length) root.append(node('p', 'No SSH accounts yet.'));
  else if (!data.grants.length) root.append(node('p', 'No shares. Ownership does not grant connection access.'));
  for (const g of data.grants) {
    const row = node('div');
    row.className = 'host-share-row';
    const name = node('strong', data.identities.find(i => i.id === g.identity_id)?.username || 'SSH account');
    const person = (g.subject_type === 'user' ? data.users : data.groups).find(u => u.id === g.subject_id);
    const description = node(
      'span',
      (person?.username || person?.name || 'Unavailable ' + g.subject_type) +
        ' · ' +
        labels
          .filter(([, , bit]) => g.capabilities & bit)
          .map(([, label]) => label)
          .join(', ')
    );
    description.className = 'muted';
    const info = node('div');
    info.className = 'grow';
    info.append(name, description);
    const edit = node('button', 'Edit');
    edit.type = 'button';
    edit.disabled = !person;
    edit.dataset.unavailable = String(!person);
    edit.setAttribute('aria-label', 'Edit share for ' + (person?.username || person?.name || 'unavailable recipient'));
    edit.onclick = () => {
      editor.open = true;
      account.value = String(g.identity_id);
      recipient.value = g.subject_type + ':' + g.subject_id;
      sync();
      account.focus();
    };
    const revoke = node('button', 'Revoke');
    revoke.type = 'button';
    revoke.setAttribute(
      'aria-label',
      'Revoke share for ' + (person?.username || person?.name || 'unavailable recipient')
    );
    revoke.onclick = async () => {
      const current = context;
      if (!current || current.busy) return;
      if (!(await UI.confirm('Revoke this share?', 'Access depending on this share is revoked immediately.'))) return;
      if (context !== current) return;
      await mutate(current, {
        identity_id: g.identity_id,
        subject_type: g.subject_type,
        subject_id: g.subject_id,
        enabled: false
      });
    };
    row.append(info, edit, revoke);
    root.append(row);
  }
  sync();
}
function busy(value) {
  for (const element of dialog.querySelectorAll(
    'section button,form input,form select,form button,form textarea,#hostShareRows button'
  ))
    element.disabled = value || element.dataset.unavailable === 'true';
  if (context) context.busy = value;
}
async function fetchSettings(current) {
  const data = await api('/api/hosts/settings?host_id=' + current.host);
  if (context !== current || !dialog.open) return false;
  current.data = data;
  render(data);
  busy(current.busy);
  return true;
}
async function mutate(current, payload) {
  if (context !== current || current.busy) return;
  busy(true);
  error('');
  try {
    await api('/api/hosts/share', payload);
    if (context === current && dialog.open) {
      await fetchSettings(current);
      error('Sharing updated.');
    }
    await current.refresh();
  } catch (e) {
    if (context === current && dialog.open) error(e.message);
    else notice(e.message, true);
  } finally {
    if (context === current && dialog.open) busy(false);
  }
}
export async function openHostSettings(host, refresh) {
  if (dialog.open) return;
  const current = { host, refresh, data: null, busy: false };
  context = current;
  $('hostSettingsTitle').textContent = 'Host Settings';
  $('hostSettingsOwner').textContent = '';
  $('hostSettingsAddress').textContent = '';
  $('hostShareRows').replaceChildren();
  editor.hidden = true;
  editor.open = false;
  error('Loading…');
  dialog.showModal();
  try {
    if (await fetchSettings(current)) error('');
  } catch (e) {
    if (context === current && dialog.open) error(e.message);
  }
}
account.onchange = sync;
recipient.onchange = sync;
form.onsubmit = async event => {
  event.preventDefault();
  const current = context;
  if (!current?.data || current.busy) return;
  const capabilities = [...form.querySelectorAll('input[type=checkbox]:checked')].map(x => x.value);
  if (!capabilities.length) return error('Select at least one capability, or revoke the share.');
  await mutate(current, { ...selected(), enabled: true, capabilities });
};
recoveryForm.onsubmit = async event => {
  event.preventDefault();
  const current = context;
  if (!current?.data?.recovery || current.busy) return;
  const payload = {
    host_id: current.host,
    notes: $('recoveryNotes').value,
    shared: $('recoveryShared').checked,
    kvm: $('recoveryKvm').checked,
    hypervisor: $('recoveryHypervisor').checked
  };
  busy(true);
  error('');
  try {
    await api('/api/hosts/recovery', payload);
    if (await fetchSettings(current)) error('Console & recovery settings saved.');
    await current.refresh();
  } catch (e) {
    if (context === current && dialog.open) error(e.message);
  } finally {
    if (context === current && dialog.open) busy(false);
  }
};
$('closeHostSettings').onclick = () => dialog.close();
dialog.addEventListener('close', () => {
  context = null;
  recoverySettings.hidden = true;
  recoverySettings.open = false;
  recoveryForm.reset();
  credentials.replaceChildren();
  account.replaceChildren();
  recipient.replaceChildren();
  editor.hidden = true;
  editor.open = false;
  $('hostShareRows').replaceChildren();
});
