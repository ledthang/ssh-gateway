import { $ } from '../shared/dom.mjs';
import { UI } from '../shared/dialog.mjs';
import { adminState, notify, api } from './state.mjs';
import { openEditor } from './editors.mjs';
import { button, section } from './tables.mjs';
import { accountType } from './choices.mjs';
import { action, render } from './resources.mjs';
import { renderAccess, refreshKeys } from './accounts.mjs';
import { loadReviewer } from './reviewer.mjs';
import { loadDiscord } from './discord.mjs';

async function transferSettings(data) {
  const field = $('transferGiB'),
    button = $('transferSettings').querySelector('button');
  field.disabled = button.disabled = true;
  try {
    const result = await api('/api/settings/transfers', data);
    field.value = result.gib;
    if (data) notify('Transfer limit saved.');
  } catch (e) {
    notify(e.message);
  } finally {
    field.disabled = button.disabled = false;
  }
}
$('transferSettings').onsubmit = e => {
  e.preventDefault();
  void transferSettings({ gib: $('transferGiB').valueAsNumber });
};
const views = {
  transfers: {
    title: 'File transfers',
    description: 'Set the maximum size for each SFTP upload and download (1–1024 GiB).',
    actions: []
  },
  hosts: {
    title: 'Hosts',
    description: 'SSH destinations. Add a host, then configure its accounts.',
    actions: [['hostForm', 'Add host']]
  },
  users: { title: 'Users', description: 'Manage users and service accounts.', actions: [['userForm', 'Create user']] },
  groups: {
    title: 'Groups',
    description: 'Organize users and manage membership.',
    actions: [
      ['groupForm', 'Create group'],
      ['membershipForm', 'Manage membership']
    ]
  },
  jobs: {
    title: 'Jobs & approvals',
    description: 'Review requested commands, execution status and pending approvals.',
    actions: []
  },
  audit: { title: 'Audit log', description: 'Recent recorded gateway actions.', actions: [] },
  reviewer: {
    title: 'Command approval',
    description: 'Configure automated review of eligible commands and human approval fallback.',
    actions: []
  },
  console: {
    title: 'Command console',
    description: 'Run non-interactive SSH commands. For an interactive shell, open Workspace.',
    actions: []
  }
};
function userDetail(id, tab = 'overview', keyId = null) {
  navigate('users/' + id + '/' + tab + (keyId ? '/' + keyId : ''));
}
function groupDetail(id, tab = 'members') {
  navigate('groups/' + id + '/' + tab);
}
function agentLabel(a) {
  return a?.key_id ? a.owner_name + ' / ' + a.key_name : a?.name || 'Unknown key';
}
function makeTab(label, active, fn) {
  const b = button(label, fn);
  b.className = active ? 'active' : '';
  b.setAttribute('aria-pressed', String(active));
  return b;
}
function showAdmin(view) {
  const [route, id, tab, key] = String(view || 'hosts').split('/');
  adminState.adminView = route;
  if (!['hosts', 'users', 'groups', 'jobs', 'audit', 'console', 'reviewer', 'transfers'].includes(adminState.adminView))
    adminState.adminView = 'hosts';
  adminState.selectedHostId = adminState.adminView === 'hosts' && id ? Number(id) : null;
  adminState.selectedUserId = adminState.adminView === 'users' && id ? Number(id) : null;
  adminState.selectedGroupId = adminState.adminView === 'groups' && id ? Number(id) : null;
  adminState.selectedKeyId = adminState.selectedUserId && key ? Number(key) : null;
  adminState.detailTab = tab || (adminState.selectedGroupId ? 'members' : 'overview');
  const nav = adminState.adminView === 'groups' ? 'users' : adminState.adminView;
  $('mobileNav').value = nav;
  for (const b of document.querySelectorAll('[data-admin-view]')) {
    b.classList.toggle('active', b.dataset.adminView === nav);
    b.setAttribute('aria-current', b.dataset.adminView === nav ? 'page' : 'false');
  }
  $('resourceSearch').value = '';
  notify('');
  updatePage();
  if (adminState.loaded) {
    render(adminState.latestState);
    renderAccess();
    if (adminState.selectedUserId && adminState.detailTab === 'keys') void refreshKeys(adminState.selectedUserId);
  }
  if (adminState.adminView === 'transfers') void transferSettings();
  if (adminState.adminView === 'reviewer') {
    void loadReviewer();
    void loadDiscord();
  }
}
function updatePage() {
  const h = adminState.latestState.hosts.find(h => h.id === adminState.selectedHostId),
    u = adminState.latestUsers.find(u => u.id === adminState.selectedUserId),
    g = adminState.latestGroups.find(g => g.id === adminState.selectedGroupId);
  let title = views[adminState.adminView]?.title || 'Users',
    desc = views[adminState.adminView]?.description || '',
    actions = [],
    tabs = [];
  const add = (label, fn, primary = false) => {
    const b = button(label, fn);
    if (primary) b.className = 'primary';
    actions.push(b);
  };
  if (adminState.adminView === 'hosts') {
    if (adminState.selectedHostId) {
      title = h?.name || 'Host';
      desc = h ? h.address + ':' + h.port : '';
      tabs.push(makeTab('All hosts', false, () => navigate('hosts')));
      if (h && h.owner_id != null && h.owner_id === adminState.currentAdminUserId) {
        add('Edit host', async () => {
          const d = await UI.fields(
            'Edit host',
            'The address is fixed. A managed host can change its SSH port; existing connections and execution approvals will be reset.',
            [
              { name: 'name', label: 'Name', value: h.name },
              { name: 'address', label: 'Address', value: h.address },
              { name: 'port', label: 'Port', type: 'number', value: h.port },
              { name: 'folder', label: 'Group', value: h.folder, required: false }
            ]
          );
          if (d) {
            if (
              d.port !== h.port &&
              !(await UI.confirm(
                'Change SSH port?',
                h.address +
                  ':' +
                  h.port +
                  ' → ' +
                  h.address +
                  ':' +
                  d.port +
                  '. Existing connections and execution approvals will be revoked. The same pinned server key is required.'
              ))
            )
              return;
            await action('/api/hosts/update', { id: h.id, expected_port: h.port, ...d });
          }
        });
        if (!h.enabled)
          add('Archive host', async () => {
            if (
              await UI.confirm(
                'Archive ' + h.name + '?',
                'Disable all accounts and revoke managed keys first. Access is removed permanently; history is retained.'
              )
            ) {
              const result = await action('/api/hosts/archive', { id: h.id, confirm: true });
              if (result) navigate('hosts');
            }
          });
        add('Add SSH account', () => openEditor('identityForm', { host_id: h.id }), true);
      }
    } else add('Add host', () => openEditor('hostForm'), true);
  } else if (['users', 'groups'].includes(adminState.adminView)) {
    tabs = [
      makeTab('Users', adminState.adminView === 'users' && !adminState.selectedUserId, () => navigate('users')),
      makeTab('Groups', adminState.adminView === 'groups' && !adminState.selectedGroupId, () => navigate('groups'))
    ];
    if (adminState.selectedUserId) {
      title = u?.username || 'User';
      desc =
        u && adminState.detailTab !== 'overview'
          ? accountType(u.kind, u.role) + (u.enabled ? ' · Active' : ' · Disabled')
          : '';
      tabs = [
        makeTab('All users', false, () => navigate('users')),
        ...['overview', 'permissions', 'keys'].map(t =>
          makeTab(
            t === 'overview' ? 'Overview' : t === 'permissions' ? 'Access' : 'API keys',
            adminState.detailTab === t,
            () => userDetail(adminState.selectedUserId, t)
          )
        )
      ];
      if (u && adminState.detailTab !== 'permissions') {
        if (adminState.detailTab === 'keys')
          add('Create API key', () => openEditor('apiKeyForm', { user_id: u.id }), true);
        else add('Add group', () => openEditor('membershipForm', { user_id: u.id, enabled: 'true' }));
      }
    } else if (adminState.selectedGroupId) {
      title = g?.name || 'Group';
      desc = g?.description || 'User group';
      tabs = [
        makeTab('All groups', false, () => navigate('groups')),
        makeTab('Members', adminState.detailTab !== 'permissions', () =>
          groupDetail(adminState.selectedGroupId, 'members')
        ),
        makeTab('Permissions', adminState.detailTab === 'permissions', () =>
          groupDetail(adminState.selectedGroupId, 'permissions')
        )
      ];
      if (g && adminState.detailTab !== 'permissions') {
        add('Add member', () => openEditor('membershipForm', { group_id: g.id, enabled: 'true' }), true);
      }
    } else if (adminState.adminView === 'users') {
      title = 'Users';
      desc = 'Select a user to manage access, groups and API keys.';
      add('Create user', () => openEditor('userForm'), true);
    } else if (adminState.adminView === 'groups') {
      title = 'Groups';
      desc = '';
      add('Create group', () => openEditor('groupForm'), true);
    }
  }
  $('adminTitle').textContent = title;
  $('adminDescription').textContent = desc;
  $('pageActions').replaceChildren(...actions);
  $('operationTabs').replaceChildren(...tabs);
  $('operationTabs').hidden = !tabs.length;
  $('folderFilter').hidden = adminState.adminView !== 'hosts' || !!adminState.selectedHostId;
  document
    .querySelectorAll('section[data-admin-pane]')
    .forEach(p => (p.hidden = p.dataset.adminPane !== adminState.adminView));
  applyFilter();
  if (adminState.adminView === 'console') document.querySelector('section[data-admin-pane=console]').hidden = false;
}
function navigate(view) {
  history.pushState(null, '', '#' + view);
  showAdmin(view);
  $('adminTitle').focus({ preventScroll: true });
}
for (const b of document.querySelectorAll('[data-admin-view]'))
  b.addEventListener('click', () => navigate(b.dataset.adminView));
window.addEventListener('popstate', () => showAdmin(location.hash.slice(1)));
$('hostFolderFilter').addEventListener('change', () => render(adminState.latestState));
function applyFilter() {
  const q = $('resourceSearch').value.trim().toLowerCase();
  let count = 0,
    total = 0;
  for (const row of document.querySelectorAll('[data-admin-pane]:not([hidden]) tr[data-search]')) {
    const match = !q || row.dataset.search.includes(q);
    row.hidden = !match;
    total++;
    if (match) count++;
  }
  const detail = adminState.selectedHostId || adminState.selectedUserId || adminState.selectedGroupId;
  $('listToolbar').hidden =
    ['console', 'reviewer', 'transfers'].includes(adminState.adminView) || !!(detail && !q && total < 6);
  $('resultCount').textContent =
    count === total ? count + ' ' + (count === 1 ? 'entry' : 'entries') : count + ' of ' + total + ' entries';
  $('resultCount').hidden = adminState.adminView === 'console';
}
$('resourceSearch').addEventListener('input', applyFilter);
function initNavigation() {
  for (const group of document.querySelectorAll('.nav-group')) {
    const optgroup = document.createElement('optgroup');
    optgroup.label = group.querySelector('.nav-label').textContent;
    for (const b of group.querySelectorAll('[data-admin-view]'))
      optgroup.append(new Option(views[b.dataset.adminView].title, b.dataset.adminView));
    $('mobileNav').append(optgroup);
  }
  $('mobileNav').addEventListener('change', () => navigate($('mobileNav').value));
}

export {
  views,
  userDetail,
  groupDetail,
  agentLabel,
  makeTab,
  showAdmin,
  updatePage,
  navigate,
  applyFilter,
  initNavigation
};
