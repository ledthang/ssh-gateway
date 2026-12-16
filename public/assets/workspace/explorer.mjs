import { UI } from '../shared/dialog.mjs';
import { $, node } from '../shared/dom.mjs';
import { GatewayAuth } from '../shared/auth.mjs';
import { state, notice, api, identity, hostFor } from './state.mjs';
import { showView, updateSelection } from './shell.mjs';
import { activate, createTab, closeTab, tabTargetAvailable } from './terminal.mjs';
import { refreshSerialPort } from './serial.mjs';
import { openRecovery } from './recovery.mjs';
import { openHostSettings } from './host-settings.mjs';

async function load({ signal } = {}) {
  const result = await api('/api/workspace/state', undefined, signal);
  state.hosts = result.hosts;
  state.identities = result.identities;
  const grant = result.enrollment,
    claim = $('claimServer');
  claim.hidden = !grant;
  claim.onclick = grant
    ? async () => {
        try {
          const name = await UI.input(
            'Add server',
            grant.username +
              '@' +
              grant.address +
              ' port ' +
              grant.port +
              '. This creates a disabled draft and uses your one-time permission.'
          );
          if (!name) return;
          const created = await api('/api/enrollment/claim', { name, id: grant.id });
          await load();
          await openHostSettings(created.id, load);
        } catch (e) {
          notice(e.message, true);
        }
      }
    : null;
  const folders = [...new Set(state.hosts.map(h => h.folder).filter(Boolean))].sort();
  const selected = $('groups').value;
  $('groups').replaceChildren(new Option('All folders', ''));
  for (const folder of folders) $('groups').add(new Option(folder, folder));
  $('groups').value = folders.includes(selected) ? selected : '';
  for (const [id, tab] of state.tabs) if (!tabTargetAvailable(tab)) closeTab(id);
  updateSelection();
  renderHosts();
  refreshPicker();
  void refreshSerialPort();
}
function selectIdentity(id) {
  state.selected = id;
  for (const row of $('hostList').querySelectorAll('.host-row'))
    row.classList.toggle('selected', Number(row.dataset.identity) === id);
}
function connectIdentity(id) {
  const account = state.identities.find(i => i.id === id);
  if (!account?.enabled || !account.capabilities.includes('ssh:connect') || !hostFor(account.host_id)?.enabled)
    return notice('Terminal access not granted.', true);
  selectIdentity(id);
  void createTab();
}
// Search scoped accounts independently of the explorer's folder and favorite filters.
function renderPicker(input, results) {
  const query = input.value.trim().toLowerCase();
  const hosts = new Map(state.hosts.map(h => [h.id, h]));
  const matching = [];
  for (const i of state.identities) {
    const h = hosts.get(i.host_id);
    if (!h?.enabled || h.suspended || !i.enabled || !i.capabilities.includes('ssh:connect')) continue;
    if (![h.name, h.folder, i.username + '@' + h.address + ':' + h.port].join(' ').toLowerCase().includes(query))
      continue;
    matching.push({ h, i });
  }
  matching.sort(
    (a, b) =>
      Number(b.h.favorite) - Number(a.h.favorite) ||
      a.h.name.localeCompare(b.h.name) ||
      a.i.username.localeCompare(b.i.username)
  );
  const focused = results.contains(document.activeElement) ? document.activeElement.dataset.choice : null;
  results.replaceChildren();
  const picker = results.id === 'sessionResults';
  const add = ({ h, i }, choice, label, detail, action) => {
    const row = node('button');
    row.type = 'button';
    row.dataset.account = String(i.id);
    row.dataset.choice = choice;
    const target = node('span');
    target.append(node('strong', label), node('small', i.username + '@' + h.address + ':' + h.port));
    row.append(target, node('span', detail));
    row.onclick = () => {
      if ($('sessionDialog').open) $('sessionDialog').close();
      action();
    };
    results.append(row);
  };
  if (picker) {
    const open = [...state.tabs].filter(([, tab]) => matching.some(({ i }) => i.id === tab.identity));
    if (open.length) results.append(node('h3', 'Open sessions'));
    for (const [id, tab] of open) {
      const account = matching.find(({ i }) => i.id === tab.identity);
      add(account, 'tab:' + id, tab.label, tab.status, () => {
        showView('terminal');
        activate(id);
      });
    }
    if (matching.length) results.append(node('h3', 'New session'));
  }
  for (const favorite of [true, false]) {
    const rows = matching.filter(({ h }) => !!h.favorite === favorite);
    if (!rows.length) continue;
    if (!picker) results.append(node('h3', favorite ? 'Favorites' : 'Available accounts'));
    for (const account of rows)
      add(
        account,
        'new:' + account.i.id,
        account.h.name,
        picker ? 'New session' : account.h.folder || 'Ungrouped',
        () => connectIdentity(account.i.id)
      );
  }
  if (focused) {
    const previous = [...results.querySelectorAll('button')].find(row => row.dataset.choice === focused);
    (previous || input).focus({ preventScroll: true });
  }
  if (!results.childElementCount)
    results.append(node('p', query ? 'No matching SSH accounts.' : 'No SSH accounts available.'));
}

function wirePicker(input, results) {
  input.oninput = () => renderPicker(input, results);
  input.onkeydown = event => {
    const rows = results.querySelectorAll('button');
    if (event.key === 'ArrowDown' && rows.length) {
      event.preventDefault();
      rows[0].focus();
    } else if (event.key === 'Enter' && !event.isComposing && rows.length === 1) {
      event.preventDefault();
      rows[0].click();
    }
  };
  results.onkeydown = event => {
    if (!['ArrowDown', 'ArrowUp'].includes(event.key)) return;
    const rows = [...results.querySelectorAll('button')];
    const index = rows.indexOf(event.target);
    if (index < 0) return;
    event.preventDefault();
    const next = index + (event.key === 'ArrowDown' ? 1 : -1);
    (next < 0 ? input : rows[next] || event.target).focus();
  };
}
wirePicker($('findConnection'), $('quickAccounts'));
wirePicker($('sessionQuery'), $('sessionResults'));
$('sessionPicker').onclick = () => {
  $('sessionQuery').value = '';
  renderPicker($('sessionQuery'), $('sessionResults'));
  $('sessionDialog').showModal();
  $('sessionQuery').focus();
};
$('closePicker').onclick = () => $('sessionDialog').close();
function refreshPicker() {
  if (!$('emptyTerminal').hidden) renderPicker($('findConnection'), $('quickAccounts'));
  if ($('sessionDialog').open) renderPicker($('sessionQuery'), $('sessionResults'));
}
$('filterOptions').onclick = () => {
  const options = $('connectionOptions');
  options.hidden = !options.hidden;
  $('filterOptions').setAttribute('aria-expanded', String(!options.hidden));
};

function hostAction(label, name, shape) {
  const button = node('button');
  button.type = 'button';
  button.className = 'quiet host-settings-link';
  button.title = label + ' for ' + name;
  button.setAttribute('aria-label', button.title);
  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  svg.setAttribute('viewBox', '0 0 16 16');
  svg.setAttribute('aria-hidden', 'true');
  const path = document.createElementNS(svg.namespaceURI, 'path');
  path.setAttribute('d', shape);
  svg.append(path);
  button.append(svg);
  return button;
}

// Update session children independently of the host tree so connection state
// changes do not collapse folders or replace a focused session control.
function renderSessionChildren() {
  for (const group of $('hostList').querySelectorAll('.account-sessions')) {
    const identityId = Number(group.dataset.identity);
    const sessions = [...state.tabs].filter(([, tab]) => !tab.serial && tab.identity === identityId);
    const existing = new Map([...group.children].map(button => [button.dataset.session, button]));
    for (const [id, tab] of sessions) {
      let button = existing.get(id);
      if (!button) {
        button = node('button');
        button.type = 'button';
        button.className = 'explorer-session';
        button.dataset.session = id;
        const dot = node('span');
        dot.setAttribute('aria-hidden', 'true');
        const label = node('span');
        label.className = 'explorer-session-label';
        const status = node('span');
        status.className = 'explorer-session-status';
        button.append(dot, label, status);
        button.onclick = () => {
          if (state.tabs.has(id)) {
            showView('terminal');
            activate(id);
          }
        };
        group.append(button);
      }
      existing.delete(id);
      const [dot, label, status] = button.children;
      dot.className = 'session-dot ' + tab.status.toLowerCase();
      label.textContent = 'Terminal ' + tab.sessionNumber;
      status.textContent = tab.status;
      button.title = tab.label + ' (' + tab.status + ')';
      button.setAttribute(
        'aria-label',
        'Focus ' + tab.label + ' terminal ' + tab.sessionNumber + ' (' + tab.status + ')'
      );
      button.setAttribute('aria-pressed', String(state.current === id));
    }
    for (const button of existing.values()) {
      if (document.activeElement === button)
        group.previousElementSibling?.querySelector('.identity')?.focus({ preventScroll: true });
      button.remove();
    }
    group.hidden = sessions.length === 0;
  }
}
function renderHosts() {
  const wrap = $('hostList'),
    focused = document.activeElement;
  const focusedFavorite =
    wrap.contains(focused) && focused.matches('.star') ? focused.closest('.host-row')?.dataset.identity : null;
  wrap.replaceChildren();
  const restoreFavoriteFocus = () => {
    if (!focusedFavorite) return;
    const replacement = [...wrap.querySelectorAll('.host-row')]
      .find(row => row.dataset.identity === focusedFavorite)
      ?.querySelector('.star');
    (replacement && !replacement.hidden ? replacement : $('filterOptions')).focus({ preventScroll: true });
  };
  const query = $('filter').value.trim().toLowerCase(),
    group = $('groups').value,
    onlyFavorites = $('favorites').checked;
  const hosts = state.hosts
    .filter(h => (!group || h.folder === group) && (!onlyFavorites || h.favorite))
    .sort((a, b) => Number(b.favorite) - Number(a.favorite) || a.name.localeCompare(b.name));
  const folders = new Map();
  for (const h of hosts) {
    const matches = state.identities.filter(
      i => i.host_id === h.id && [h.name, h.address, h.folder, i.username].join(' ').toLowerCase().includes(query)
    );
    if (!matches.length && !(h.can_manage && [h.name, h.address, h.folder].join(' ').toLowerCase().includes(query)))
      continue;
    const name = h.folder || 'Ungrouped';
    if (!folders.has(name)) folders.set(name, []);
    folders.get(name).push(...(matches.length ? matches.map(i => ({ h, i })) : [{ h, i: null }]));
  }
  const entries = [...folders.values()].flat();
  const total = entries.filter(entry => entry.i).length;
  $('connectionCount').textContent = total + (total === 1 ? ' account' : ' accounts');
  const filters = Number(!!group) + Number(onlyFavorites);
  $('filterOptions').textContent = filters ? 'Filters (' + filters + ')' : 'Filters';
  $('toggleFolders').disabled = !!query || !folders.size;
  if (!folders.size) {
    const p = node('p', state.hosts.length ? 'No matching SSH accounts.' : 'No connections configured.');
    p.className = 'muted';
    p.style.padding = '12px';
    wrap.append(p);
    restoreFavoriteFocus();
    return;
  }
  for (const [folder, items] of [...folders].sort((a, b) => a[0].localeCompare(b[0]))) {
    const details = node('details');
    details.className = 'folder';
    details.dataset.folder = folder;
    details.open = !!query || !state.collapsed.has(folder);
    const summary = node('summary');
    const name = node('span', folder),
      count = node('span', items.filter(x => x.i).length);
    name.className = 'folder-name';
    count.className = 'folder-count';
    summary.append(name, count);
    details.append(summary);
    details.addEventListener('toggle', () => {
      if (query || !details.isConnected) return;
      if (details.open) state.collapsed.delete(folder);
      else state.collapsed.add(folder);
      updateFolderButton();
    });
    let lastHost = null,
      hostGroup = null;
    for (const { h, i } of items) {
      if (lastHost !== h.id) {
        lastHost = h.id;
        const multi = items.filter(entry => entry.h.id === h.id).length > 1;
        hostGroup = node(multi ? 'details' : 'div');
        hostGroup.className = 'host-group';
        if (multi) {
          hostGroup.open = !!query || !state.collapsedHosts.has(h.id);
          const groupNode = hostGroup;
          groupNode.addEventListener('toggle', () => {
            if (query || !groupNode.isConnected) return;
            if (groupNode.open) state.collapsedHosts.delete(h.id);
            else state.collapsedHosts.add(h.id);
          });
        }
        const header = node(multi ? 'summary' : 'div');
        header.className = 'host-group-heading';
        const title = node('strong', h.name),
          address = node('span', h.address + ':' + h.port);
        address.className = 'muted';
        header.append(title, address);
        if (multi) header.setAttribute('aria-label', h.name + ' SSH accounts');
        hostGroup.append(header);
        details.append(hostGroup);
        const actions = node('span');
        actions.className = 'host-group-actions';
        if (h.can_manage) {
          const settings = hostAction('Host Settings', h.name, 'M1 5h3m4 0h7M1 11h7m4 0h3M4 3h4v4H4zM8 9h4v4H8z');
          settings.onclick = () => void openHostSettings(h.id, load);
          actions.append(settings);
        }
        if (h.recovery_available) {
          const recovery = hostAction(
            'Console & recovery',
            h.name,
            'M15 8a7 7 0 1 1-14 0 7 7 0 1 1 14 0M11 8a3 3 0 1 1-6 0 3 3 0 1 1 6 0M3 3l3 3m4 4 3 3M3 13l3-3m4-4 3-3'
          );
          recovery.onclick = () => void openRecovery(h.id);
          actions.append(recovery);
        }
        if (actions.childElementCount) header.append(actions);
      }
      if (!i) {
        const empty = node('p', 'No matching SSH accounts');
        empty.className = 'muted host-empty';
        hostGroup.append(empty);
        continue;
      }
      const row = node('div');
      row.className = 'host-row' + (state.selected === i.id ? ' selected' : '');
      row.dataset.identity = String(i.id);
      const select = node('button');
      select.className = 'identity';
      select.type = 'button';
      select.setAttribute('aria-label', 'New SSH connection: ' + h.name + ' / ' + i.username);
      select.disabled = !h.enabled || !i.enabled || !i.capabilities.includes('ssh:connect');
      const dot = node('span');
      dot.className =
        'identity-dot' +
        ([...state.tabs.values()].some(t => t.identity === i.id && t.status === 'Connected') ? ' enabled' : '');
      dot.setAttribute('aria-hidden', 'true');
      const label = node('span');
      label.className = 'label';
      label.append(node('span', i.username));
      select.append(dot, label);
      select.title = 'New SSH connection: ' + h.name + ' / ' + i.username;
      select.addEventListener('click', () => connectIdentity(i.id));
      const star = node('button', h.favorite ? '★' : '☆');
      star.type = 'button';
      star.className = 'star';
      star.hidden = !h.can_manage;
      star.setAttribute('aria-label', 'Favorite ' + h.name);
      star.setAttribute('aria-pressed', String(!!h.favorite));
      star.addEventListener('click', () => void organize(h, !h.favorite, h.folder || ''));
      row.append(select, star);
      hostGroup.append(row);
      const sessions = node('div');
      sessions.className = 'account-sessions';
      sessions.dataset.identity = String(i.id);
      sessions.setAttribute('role', 'group');
      sessions.setAttribute('aria-label', 'Open terminals for ' + h.name + ' / ' + i.username);
      sessions.hidden = true;
      hostGroup.append(sessions);
    }
    wrap.append(details);
  }
  renderSessionChildren();
  updateFolderButton();
  restoreFavoriteFocus();
}
function updateFolderButton() {
  const groups = [...$('hostList').querySelectorAll('.folder')];
  $('toggleFolders').textContent = groups.some(g => g.open) ? 'Collapse all' : 'Expand all';
}
$('toggleFolders').onclick = () => {
  const groups = [...$('hostList').querySelectorAll('.folder')],
    open = !groups.some(g => g.open);
  for (const group of groups) {
    group.open = open;
    if (open) state.collapsed.delete(group.dataset.folder);
    else state.collapsed.add(group.dataset.folder);
  }
  updateFolderButton();
};
async function organize(host, favorite, folder) {
  try {
    await api('/api/hosts/organize', { id: host.id, favorite, folder });
    await load();
    notice('Host organization saved.');
  } catch (error) {
    notice(error.message, true);
  }
}

$('filter').addEventListener('input', renderHosts);
$('groups').addEventListener('change', renderHosts);
$('favorites').addEventListener('change', renderHosts);
$('reload').addEventListener('click', () => void load().catch(e => notice(e.message)));
$('logout').addEventListener('click', () => void GatewayAuth.logout());

export { load, selectIdentity, connectIdentity, renderHosts, refreshPicker, renderSessionChildren };
