import { stateLabel, $, text, capabilityLabels } from '../shared/dom.mjs';
import { UI } from '../shared/dialog.mjs';
import { adminState, notify, api } from './state.mjs';
import { userDetail, groupDetail, updatePage } from './navigation.mjs';
import { editorData, closeEditor, openEditor } from './editors.mjs';
import { button, createTable, section } from './tables.mjs';
import { accountType, identityLabel, refreshChoices } from './choices.mjs';
import { action, refresh } from './resources.mjs';

function accountName(id) {
  const i = adminState.latestState.identities.find(i => i.id === id);
  return i ? identityLabel(i) : 'Unknown account';
}
function renderPermissions(root, type, id) {
  const target = section(root, 'Configured SSH shares', 'permissionRows');
  const help = text(
    'p',
    'Each row shows one direct or inherited share. Host availability, account status and API key scope still apply. The host owner manages shares in Host Settings.'
  );
  help.className = 'description';
  target.before(help);
  const items = adminState.latestGrants
    .filter(g => g.subject_type === type && g.subject_id === id)
    .map(g => ({ ...g, account: accountName(g.identity_id), source: 'Direct', direct: true }));
  if (type === 'user') {
    const memberships = adminState.latestMembers.filter(m => m.user_id === id);
    items.push(
      ...adminState.latestGrants
        .filter(g => g.subject_type === 'group' && memberships.some(m => m.group_id === g.subject_id))
        .map(g => ({
          ...g,
          account: accountName(g.identity_id),
          source: adminState.latestGroups.find(x => x.id === g.subject_id)?.name || 'Group',
          direct: false
        }))
    );
  }
  for (const item of items) {
    item.permissions =
      capabilityLabels
        .filter(([, , bit]) => item.capabilities & bit)
        .map(([, label]) => label)
        .join(', ') || 'None';
  }
  createTable('permissionRows', items, ['account', 'source', 'permissions']);
}
function renderKeyAccess(root, agent) {
  if (!agent) return;
  const owner = adminState.latestUsers.find(u => u.id === agent.user_id);
  const allowed =
    !!owner?.enabled &&
    !owner.must_change &&
    owner.role !== 'viewer' &&
    agent.enabled &&
    !agent.key_revoked &&
    agent.key_expires > Date.now();
  const matching = adminState.latestState.grants.filter(g => g.agent_id === agent.id);
  const leases = adminState.latestState.leases.filter(l => l.agent_id === agent.id);
  section(root, 'Execution policy', 'keyPermissions');
  const rows = matching.map(g => {
    const lease = leases.filter(l => l.identity_id === g.identity_id).sort((a, b) => b.expires - a.expires)[0];
    const rootAccount = adminState.latestState.identities.some(i => i.id === g.identity_id && i.username === 'root');
    let access = g.mode === 'denied' ? 'Denied' : g.mode === 'standing' ? 'Standing' : 'Temporary';
    if (g.effective_mode === 'denied' && g.mode !== 'denied') access += ' · unavailable';
    else if (g.mode === 'standing') access += ' · approval required for each command';
    else if (g.mode === 'temporary') {
      access += lease ? ' · expires ' + new Date(lease.expires).toLocaleString() : ' · no active lease';
      if (rootAccount || g.approval_mode === 'manual') access += ' · one-shot approvals only';
    }
    return { ...g, account: accountName(g.identity_id), rootAccount, access_state: access };
  });
  createTable('keyPermissions', rows, ['account', 'access_state'], (g, td) => {
    const scope = { agent_id: agent.id, identity_id: g.identity_id };
    if (allowed) td.append(button('Change mode', () => openEditor('grantForm', { ...scope, mode: g.mode })));

    if (allowed && g.effective_mode === 'temporary') {
      td.append(button('Create lease', () => openEditor('leaseForm', scope)));
      if (!g.rootAccount) {
        const mode = g.approval_mode === 'manual' ? 'standard' : 'manual';
        td.append(
          button(mode === 'manual' ? 'Require approval each time' : 'Use standard approval policy', async () => {
            if (
              await UI.confirm(
                'Change command approval policy?',
                'Existing leases, reusable approvals and current requests for this account will be revoked. A new temporary lease is required.'
              )
            )
              await action('/api/command-policy/mode', { ...scope, mode });
          })
        );
      }
    }
  });
  if (!leases.length) return;
  section(root, 'Active leases', 'keyLeases');
  createTable(
    'keyLeases',
    leases.map(l => ({ ...l, account: accountName(l.identity_id) })),
    ['account', 'expires'],
    (l, td) =>
      td.append(
        button('Revoke', async () => {
          if (
            await UI.confirm(
              'Revoke lease for ' + l.account + '?',
              'This ends temporary access for ' + agent.key_name + ' on this account.'
            )
          )
            await action('/api/leases/revoke', { id: l.id });
        })
      )
  );
}
function renderUserMcpAccess(root, user) {
  const keys = adminState.latestState.agents.filter(a => a.key_id && a.user_id === user.id && !a.key_revoked);
  if (!keys.length) return;
  const selected =
    keys.find(a => a.key_id === adminState.selectedKeyId) || keys.find(a => a.key_expires > Date.now()) || keys[0];
  const holder = document.createElement('div');
  holder.className = 'mcp-permission-context';
  const field = document.createElement('label');
  field.className = 'field';
  field.textContent = 'MCP API key';
  const selector = document.createElement('select');
  selector.setAttribute('aria-label', 'MCP API key');
  for (const key of keys)
    selector.add(new Option(key.key_name + (key.key_expires <= Date.now() ? ' (Expired)' : ''), String(key.key_id)));
  selector.value = String(selected.key_id);
  selector.onchange = () => userDetail(user.id, 'permissions', Number(selector.value));
  field.append(selector);
  const note = text(
    'p',
    'Keys inherit SSH access above. Execution policy can only restrict that access; temporary mode requires a lease.'
  );
  note.className = 'description';
  holder.append(field, note);
  root.append(holder);
  renderKeyAccess(root, selected);
}
async function renderSerialGrant(overview, user) {
  const row = document.createElement('div');
  row.className = 'account-property';
  row.hidden = true;
  overview.append(row);
  const current = () =>
    row.isConnected &&
    adminState.adminView === 'users' &&
    adminState.detailTab === 'overview' &&
    adminState.selectedUserId === user.id;
  async function refreshGrant() {
    try {
      const { port, grants } = await api('/api/serial/grants');
      if (!current()) return;
      if (!port) {
        row.hidden = true;
        row.replaceChildren();
        return;
      }
      const granted = grants.some(grant => grant.user_id === user.id);
      const label = text('span', 'Serial console'),
        value = text('strong', port.label + (granted ? ' · Granted' : ' · Not granted'));
      const c = button(granted ? 'Revoke' : 'Grant', async () => {
        c.disabled = true;
        try {
          if (
            !(await UI.confirm(
              granted ? 'Revoke serial access?' : 'Grant serial access?',
              granted
                ? 'End any active serial session for ' + user.username + ' on ' + port.label + '.'
                : 'Allow ' +
                    user.username +
                    ' to control ' +
                    port.label +
                    ' from an MFA-authenticated browser session. This does not grant SSH access.'
            ))
          )
            return;
          if (!current()) return;
          await api('/api/serial/grants', {
            port_id: port.id,
            user_id: user.id,
            enabled: !granted,
            expected_enrollment: port.enrollment
          });
          if (current()) {
            notify(granted ? 'Serial access revoked.' : 'Serial access granted.');
            await refreshGrant();
          }
        } catch (error) {
          if (current()) {
            notify(error.message, true);
            await refreshGrant();
          }
        } finally {
          c.disabled = !granted && !user.enabled;
        }
      });
      c.setAttribute('aria-label', (granted ? 'Revoke' : 'Grant') + ' serial access');
      c.disabled = !granted && !user.enabled;
      row.replaceChildren(label, value, c);
      row.hidden = false;
    } catch (error) {
      if (!current()) return;
      row.replaceChildren();
      if (error.status === 404) {
        row.hidden = true;
        return;
      }
      row.append(
        text('span', 'Serial console'),
        text(
          'strong',
          error.status === 403 ? 'Sign in with MFA to manage access.' : 'Unavailable. Use Refresh to retry.'
        )
      );
      row.hidden = false;
    }
  }
  await refreshGrant();
}
function renderAccess() {
  const root = $('identityTables');
  root.replaceChildren();
  if (!['users', 'groups'].includes(adminState.adminView)) return;
  if (!adminState.identitiesLoaded) {
    root.append(text('p', 'Loading accounts and groups…'));
    return;
  }
  if (adminState.adminView === 'users' && !adminState.selectedUserId) {
    section(root, 'Users', 'userList');
    createTable(
      'userList',
      adminState.latestUsers.map(item => ({
        ...item,
        groups:
          adminState.latestMembers
            .filter(m => m.user_id === item.id)
            .map(m => adminState.latestGroups.find(g => g.id === m.group_id)?.name || '')
            .filter(Boolean)
            .join(', ') || '—'
      })),
      ['username', 'kind', 'groups', 'enabled'],
      null,
      null,
      'username',
      item => userDetail(item.id)
    );
    return;
  }
  if (adminState.adminView === 'groups' && !adminState.selectedGroupId) {
    section(root, 'Groups', 'groupsList');
    createTable(
      'groupsList',
      adminState.latestGroups.map(g => ({
        ...g,
        members: adminState.latestMembers.filter(m => m.group_id === g.id).length
      })),
      ['name', 'description', 'members'],
      null,
      null,
      'name',
      g => groupDetail(g.id)
    );
    return;
  }
  if (adminState.selectedGroupId) {
    const g = adminState.latestGroups.find(g => g.id === adminState.selectedGroupId);
    if (!g) {
      root.append(text('p', adminState.identitiesLoaded ? 'Group not found. Return to All groups.' : 'Loading group…'));
      return;
    }
    if (adminState.detailTab === 'permissions') {
      renderPermissions(root, 'group', g.id);
      return;
    }
    section(root, 'Members', 'memberRows');
    createTable(
      'memberRows',
      adminState.latestMembers
        .filter(m => m.group_id === g.id)
        .map(m => ({
          ...m,
          username: adminState.latestUsers.find(u => u.id === m.user_id)?.username || 'Unknown user'
        })),
      ['username'],
      (m, td) =>
        td.append(
          button('Remove', async () => {
            if (await UI.confirm('Remove member?', 'Inherited SSH access and dependent execution may be revoked.'))
              await action('/api/groups/member', { user_id: m.user_id, group_id: g.id, enabled: false });
          })
        ),
      null,
      'username',
      m => userDetail(m.user_id)
    );
    return;
  }
  const u = adminState.latestUsers.find(u => u.id === adminState.selectedUserId);
  if (!u) {
    root.append(text('p', adminState.identitiesLoaded ? 'User not found. Return to All users.' : 'Loading user…'));
    return;
  }
  if (adminState.detailTab === 'permissions') {
    renderPermissions(root, 'user', u.id);
    renderUserMcpAccess(root, u);
    return;
  }
  if (adminState.detailTab === 'keys') {
    section(root, 'API keys', 'keysList');
    if (adminState.keysLoadedFor !== u.id) {
      $('keysList').append(text('p', 'Loading keys…'));
      return;
    }
    createTable(
      'keysList',
      adminState.userKeys.map(k => ({
        ...k,
        key_status: k.revoked ? 'Revoked' : k.expires <= Date.now() ? 'Expired' : 'Active'
      })),
      ['name', 'scopes', 'expires', 'last_used', 'key_status'],
      (k, td) => {
        if (!k.revoked)
          td.append(
            button('Revoke', async () => {
              if (
                await UI.confirm(
                  'Revoke ' + k.name + '?',
                  'Applications using this key for ' + u.username + ' will lose access.'
                )
              )
                await action('/api/keys/revoke', { id: k.id });
            })
          );
      }
    );
    return;
  }
  const overview = section(root, 'Account', 'userOverview');
  overview.className = 'account-properties';
  const property = (label, value, control) => {
    const row = document.createElement('div');
    row.className = 'account-property';
    row.append(text('span', label), stateLabel(value));
    if (control) row.append(control);
    overview.append(row);
  };
  property('Type', accountType(u.kind, u.role));
  const status = button(u.enabled ? 'Disable' : 'Enable', async () => {
    if (
      await UI.confirm(
        (u.enabled ? 'Disable ' : 'Enable ') + u.username + '?',
        u.enabled ? 'Sessions and API keys will be revoked.' : 'Revoked keys stay revoked.'
      )
    )
      await action('/api/users/update', { id: u.id, enabled: !u.enabled });
  });
  status.disabled = u.id === adminState.currentAdminUserId;
  property('Status', u.enabled ? 'Active' : 'Disabled', status);
  if (u.kind === 'human' && u.role === 'operator') {
    const grant = u.enrollment;
    property(
      'Add server',
      grant ? grant.username + '@' + grant.address + ' port ' + grant.port : 'Not granted',
      button(grant ? 'Revoke Add server' : 'Grant Add server', async () => {
        try {
          if (grant) {
            if (
              !(await UI.confirm(
                'Revoke Add server?',
                'Only the unused permission is removed. Existing hosts keep their owner.'
              ))
            )
              return;
            await api('/api/enrollment/grant', { user_id: u.id, enabled: false, id: grant.id });
          } else {
            const fields = await UI.fields(
              'Grant Add server',
              'Authorize one server for ' +
                u.username +
                '. Verify the Ed25519 fingerprint independently before saving.',
              [
                { name: 'address', label: 'IPv4 address' },
                { name: 'port', label: 'SSH port', type: 'number', value: 22 },
                { name: 'username', label: 'SSH username' },
                { name: 'fingerprint', label: 'Ed25519 fingerprint (SHA256)' }
              ]
            );
            if (!fields) return;
            await api('/api/enrollment/grant', { user_id: u.id, enabled: true, ...fields });
          }
          await refreshIdentities();
        } catch (e) {
          notify(e.message, true);
        }
      })
    );
  }
  if (u.kind === 'human') {
    const reset = button('Reset password', async () => {
      if (await UI.confirm('Reset password for ' + u.username + '?', 'Existing sessions and API keys will be revoked.'))
        await action('/api/users/reset', { id: u.id });
    });
    property('Password', u.must_change ? 'Change required' : 'Configured', reset);
  }
  const change = button(
    u.role === 'admin' ? 'Remove administrator' : u.role === 'viewer' ? 'Enable assigned access' : 'Make administrator',
    async () => {
      const role = u.role === 'admin' || u.role === 'viewer' ? 'operator' : 'admin';
      if (
        await UI.confirm(
          'Change privileges?',
          role === 'admin'
            ? 'Grant administrator privileges and revoke existing keys and sessions.'
            : 'Change privileges and revoke existing keys and sessions. Review SSH grants before proceeding.'
        )
      )
        await action('/api/users/update', { id: u.id, role });
    }
  );
  change.disabled = u.id === adminState.currentAdminUserId;
  if (u.kind === 'human' || u.role === 'viewer')
    property(
      'Privileges',
      u.role === 'viewer' ? 'Restricted' : u.role === 'admin' ? 'Full administration' : 'Assigned permissions',
      change
    );
  if (u.kind === 'human' && u.role !== 'viewer') void renderSerialGrant(overview, u);
  section(root, 'Groups', 'userMemberships');
  createTable(
    'userMemberships',
    adminState.latestMembers
      .filter(m => m.user_id === u.id)
      .map(m => ({ ...m, name: adminState.latestGroups.find(g => g.id === m.group_id)?.name || 'Unknown group' })),
    ['name'],
    (m, td) =>
      td.append(
        button('Remove', async () => {
          if (await UI.confirm('Leave group?', 'Inherited SSH access and dependent execution may be revoked.'))
            await action('/api/groups/member', { user_id: u.id, group_id: m.group_id, enabled: false });
        })
      ),
    null,
    'name',
    m => groupDetail(m.group_id)
  );
}
async function refreshIdentities() {
  try {
    const [users, groups, members, grants] = await Promise.all([
      api('/api/users'),
      api('/api/groups'),
      api('/api/groups/members'),
      api('/api/users/grants')
    ]);
    adminState.latestUsers = users;
    adminState.latestGroups = groups;
    adminState.latestMembers = members;
    adminState.latestGrants = grants;
    adminState.identitiesLoaded = true;
    refreshChoices();
    updatePage();
    renderAccess();
    if (adminState.selectedUserId && adminState.detailTab === 'keys') await refreshKeys(adminState.selectedUserId);
  } catch (e) {
    notify('User management: ' + e.message, true);
  }
}
async function refreshKeys(userId) {
  adminState.selectedKeyOwner = userId;
  try {
    const keys = await api('/api/keys?user_id=' + encodeURIComponent(userId));
    if (adminState.selectedKeyOwner !== userId || adminState.selectedUserId !== userId) return;
    adminState.keysLoadedFor = userId;
    adminState.userKeys = keys;
    renderAccess();
  } catch (e) {
    if (adminState.selectedUserId === userId && adminState.detailTab === 'keys') {
      adminState.keysLoadedFor = null;
      const target = $('keysList');
      if (target) target.replaceChildren(text('p', 'Unable to load API keys. Use Refresh to retry.'));
      notify(e.message, true);
    }
  }
}
$('userForm')
  .elements.namedItem('account_type')
  .addEventListener('change', e => {
    $('accountTypeHint').textContent = {
      user: 'Signs in to the workspace and uses assigned SSH permissions.',
      service: 'Uses scoped API keys; cannot sign in to the WebUI.',
      admin: 'Manages the gateway. SSH access requires an explicit share.'
    }[e.target.value];
  });
for (const [id, route, numbers] of [
  ['userForm', '/api/users', []],
  ['groupForm', '/api/groups', []],
  ['membershipForm', '/api/groups/member', ['user_id', 'group_id']]
]) {
  $(id).addEventListener('submit', async e => {
    e.preventDefault();
    const data = editorData(e.target);
    if (id === 'userForm') {
      const type = data.account_type;
      delete data.account_type;
      data.kind = type === 'service' ? 'service' : 'human';
      data.role = type === 'admin' ? 'admin' : 'operator';
    }
    for (const k of numbers) data[k] = Number(data[k]);
    if (data.enabled !== undefined) data.enabled = data.enabled === 'true';
    if (adminState.editorBusy) return;
    adminState.editorBusy = true;
    const submit = e.target.querySelector('button:not([type]),button[type=submit]');
    submit.disabled = true;
    try {
      await action(route, data);
    } finally {
      adminState.editorBusy = false;
      submit.disabled = false;
    }
  });
}
$('apiKeyForm').addEventListener('submit', async e => {
  e.preventDefault();
  const data = editorData(e.target);
  data.user_id = Number(data.user_id);
  data.expires_days = Number(data.expires_days);
  data.scopes = [...e.target.querySelectorAll('[name=scope]:checked')].map(o => o.value);
  delete data.scope;
  if (!data.scopes.length) return notify('Choose at least one permission.', true);
  if (adminState.editorBusy) return;
  adminState.editorBusy = true;
  const submit = e.target.querySelector('button:not([type]),button[type=submit]');
  submit.disabled = true;
  try {
    const created = await api('/api/keys/create', data);
    closeEditor();
    await UI.secret(created.token, 'API key created');
    notify('API key created.');
    await refresh();
    if (adminState.selectedUserId === data.user_id) await refreshKeys(data.user_id);
    else userDetail(data.user_id, 'keys');
  } catch (e) {
    notify(e.message, true);
  } finally {
    adminState.editorBusy = false;
    submit.disabled = false;
  }
});

export { accountName, renderAccess, refreshIdentities, refreshKeys };
