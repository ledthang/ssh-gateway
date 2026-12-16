import { stateLabel, $, node, visibleCommand } from '../shared/dom.mjs';
import { UI } from '../shared/dialog.mjs';
import { state, notice, api } from './state.mjs';

const linkRoot = $('discordOwnerLink'),
  linkForm = $('discordOwnerConfirm'),
  linkStatus = $('discordOwnerState');
let linkBusy = false;
async function refreshDiscordLink() {
  try {
    const link = await api('/api/settings/discord/link');
    linkRoot.hidden = !link.available && !link.linked;
    $('discordOwnerStart').hidden = !link.available || link.linked;
    $('discordOwnerUnlink').hidden = !link.linked;
    linkForm.hidden = true;
    linkForm.reset();
    linkStatus.textContent = link.linked
      ? 'Linked Discord user ' + link.discord_id + '. You can unlink at any time.'
      : 'Verify Discord user ' + link.discord_id + ' from a gateway session signed in with your authenticator.';
  } catch {
    linkRoot.hidden = true;
  }
}
async function linkAction(action, code) {
  if (linkBusy) return;
  linkBusy = true;
  const controls = linkRoot.querySelectorAll('button');
  for (const button of controls) button.disabled = true;
  try {
    await api('/api/settings/discord/link', { action, ...(code ? { code } : {}) });
    if (action === 'start') {
      linkForm.hidden = false;
      linkStatus.textContent = 'Check the bot DM and enter the code here.';
      linkForm.elements.code.focus();
    } else await refreshDiscordLink();
  } catch (error) {
    linkStatus.textContent = error.message;
  } finally {
    linkBusy = false;
    for (const button of controls) button.disabled = false;
  }
}
$('discordOwnerStart').onclick = () => void linkAction('start');
$('discordOwnerUnlink').onclick = () => void linkAction('unlink');
linkForm.onsubmit = event => {
  event.preventDefault();
  void linkAction('confirm', linkForm.elements.code.value);
};
async function refreshMyKeys() {
  void refreshDiscordLink();
  try {
    const keys = await api('/api/keys');
    const root = $('myKeys');
    root.replaceChildren();
    const table = node('table'),
      head = node('tr');
    for (const label of ['Label', 'Scopes', 'Expiration', 'Last used', 'Status', '']) head.append(node('th', label));
    table.append(head);
    for (const key of keys) {
      const tr = node('tr');
      tr.append(
        node('td', key.name),
        node('td', key.scopes.join(', ')),
        node('td', new Date(key.expires).toLocaleString()),
        node('td', key.last_used == null ? 'Not recorded' : new Date(key.last_used).toLocaleString()),
        stateLabel(key.revoked ? 'Revoked' : key.expires <= Date.now() ? 'Expired' : 'Active', 'td')
      );
      const actions = node('td');
      if (!key.revoked) {
        const btn = node('button', 'Revoke');
        btn.addEventListener('click', async () => {
          if (!(await UI.confirm('Revoke ' + key.name + '?', 'Applications using this key will lose access.'))) return;
          try {
            await api('/api/keys/revoke', { id: key.id });
            await refreshMyKeys();
          } catch (e) {
            notice(e.message, true);
          }
        });
        actions.append(btn);
      }
      tr.append(actions);
      table.append(tr);
    }
    root.append(keys.length ? table : node('p', 'No API keys yet.'));
  } catch (e) {
    notice('API keys: ' + e.message);
  }
}
$('accountReload').addEventListener('click', () => void refreshMyKeys());
for (const [button, id, form, error] of [
  ['keyEditorButton', 'keyEditor', 'selfKeyForm', 'keyEditorError'],
  ['passwordEditorButton', 'passwordEditor', 'selfPasswordForm', 'passwordEditorError']
]) {
  $(button).onclick = () => {
    $(form).reset();
    if (form === 'selfKeyForm') UI.scopes($(form), UI.scopeList(state.role));
    $(error).textContent = '';
    $(id).showModal();
  };
}
for (const b of document.querySelectorAll('[data-close-editor]')) b.onclick = () => $(b.dataset.closeEditor).close();
$('selfKeyForm').addEventListener('submit', async e => {
  e.preventDefault();
  const form = e.target,
    submit = form.querySelector('button[type=submit]');
  if (submit.disabled) return;
  const data = Object.fromEntries(new FormData(form));
  data.scopes = [...form.querySelectorAll('[name=scope]:checked')].map(x => x.value);
  delete data.scope;
  if (!data.scopes.length) return ($('keyEditorError').textContent = 'Choose at least one permission.');
  data.expires_days = Number(data.expires_days);
  submit.disabled = true;
  $('keyEditorError').textContent = '';
  try {
    const created = await api('/api/keys/create', data);
    $('keyEditor').close();
    await UI.secret(created.token, 'API key created');
    notice('API key created.');
    await refreshMyKeys();
  } catch (err) {
    $('keyEditorError').textContent = err.message;
  } finally {
    submit.disabled = false;
  }
});
$('selfPasswordForm').addEventListener('submit', async e => {
  e.preventDefault();
  const data = Object.fromEntries(new FormData(e.target));
  if (data.new_password !== data.confirm_password)
    return ($('passwordEditorError').textContent = 'Passwords do not match.');
  delete data.confirm_password;
  try {
    await api('/api/auth/password', data);
    e.target.reset();
    $('passwordEditor').close();
    notice('Password changed. Other Web sessions have been signed out.');
  } catch (err) {
    $('passwordEditorError').textContent = err.message;
  }
});

export { refreshMyKeys };

const requests = $('ownerRequests'),
  list = $('requestsList'),
  statusText = $('requestsStatus');
let generation = 0,
  pageCursor = null,
  nextCursor = null;
const nextRequests = $('nextRequests');
async function refreshRequests(payload, cursor = pageCursor) {
  const current = ++generation;
  nextCursor = null;
  nextRequests.hidden = true;
  nextRequests.disabled = true;
  list.replaceChildren();
  statusText.textContent = payload ? 'Saving…' : 'Loading…';
  $('refreshRequests').disabled = true;
  try {
    if (payload) await api(payload.job_id ? '/api/approvals' : '/api/access-requests', payload);
    if (current !== generation || !requests.open) return;
    const {
      commands,
      access_requests: rows,
      next_cursor
    } = await api('/api/owner/inbox' + (cursor ? '?cursor=' + encodeURIComponent(cursor) : ''));
    if (current !== generation || !requests.open) return;
    pageCursor = cursor;
    nextCursor = next_cursor || null;
    nextRequests.hidden = !nextCursor;
    statusText.textContent =
      rows.length || commands.length
        ? nextCursor
          ? 'More requests may be available on the next page.'
          : ''
        : nextCursor
          ? 'No actionable requests on this page. Continue to the next page.'
          : cursor
            ? 'No more pending requests. Refresh to return to the first page.'
            : 'No pending requests.';
    if (commands.length) list.append(node('h3', 'Commands'));
    for (const row of commands) {
      const section = node('section'),
        command = node('pre', visibleCommand(row.command));
      command.style.whiteSpace = 'pre-wrap';
      command.style.overflowWrap = 'anywhere';
      section.style.overflowWrap = 'anywhere';
      const phase =
        row.approval_phase === 'reviewer_in_progress'
          ? 'AI review in progress'
          : row.approval_phase === 'waiting_for_owner'
            ? 'Waiting for host owner'
            : 'Review status unavailable';
      const phaseLabel = node('p', phase);
      phaseLabel.className = 'state-label ' + (row.approval_phase === 'waiting_for_owner' ? 'state-warning' : 'muted');
      section.append(
        node('strong', row.account + '@' + row.host),
        phaseLabel,
        node('p', row.address + ' port ' + row.port),
        node(
          'p',
          row.requester +
            ' via ' +
            row.key +
            ' (' +
            row.mode +
            '). Expires ' +
            new Date(row.expires).toLocaleString() +
            '.'
        ),
        command
      );
      const primary = node('div'),
        extended = node('details');
      primary.className = 'line';
      extended.append(node('summary', 'Allow repeated use'));
      const actions = [{ label: 'Approve once', approve: true }];
      if (row.reuse_options)
        actions.push(
          { label: 'Allow for 15 minutes', approve: true, reuse: 'fifteen_minutes' },
          { label: 'Allow until lease ends', approve: true, reuse: 'lease_end' }
        );
      actions.push({ label: 'Deny', approve: false });
      for (const { label, approve, reuse } of actions) {
        const button = node('button', label);
        button.type = 'button';
        button.onclick = async () => {
          if (current !== generation || !requests.open) return;
          const target = row.account + '@' + row.host + ' — ' + visibleCommand(row.command);
          const reuse_expires = reuse ? row.reuse_options[reuse] : null;
          const details = reuse
            ? 'Allow this exact command for the same key, SSH account and lease until ' +
              new Date(reuse_expires).toLocaleString() +
              '. Target and command: ' +
              target
            : target;
          if (approve && !(await UI.confirm(reuse ? label + '?' : 'Run this command once?', details))) return;
          if (current === generation && requests.open)
            void refreshRequests({ job_id: row.id, approve, ...(reuse ? { reuse, reuse_expires } : {}) });
        };
        if (!approve) button.className = 'deny-command';
        (reuse ? extended : primary).append(button);
      }
      section.append(primary);
      if (row.reuse_options) section.append(extended);
      list.append(section);
    }
    if (rows.length) list.append(node('h3', 'Access requests'));
    for (const row of rows) {
      const section = node('section');
      section.append(
        node('h3', row.account + '@' + row.host),
        node(
          'p',
          row.requester +
            ' via ' +
            row.key +
            ' requests ' +
            row.minutes +
            ' min for ' +
            row.purpose +
            '. Expires ' +
            new Date(row.expires).toLocaleString() +
            '.'
        )
      );
      section.append(node('p', row.address + ' port ' + row.port));
      const actions = node('div');
      actions.className = 'line';
      const grant = node('button', 'Grant access'),
        deny = node('button', 'Deny access');
      grant.type = deny.type = 'button';
      grant.className = 'primary';
      deny.className = 'deny-command';
      grant.onclick = async () => {
        if (current !== generation || !requests.open) return;
        const duration = node('label', 'Lease duration (minutes)'),
          minutes = node('input');
        duration.className = 'field';
        minutes.type = 'number';
        minutes.min = '1';
        minutes.max = String(row.minutes);
        minutes.step = '1';
        minutes.value = String(row.minutes);
        minutes.required = true;
        minutes.autofocus = true;
        duration.append(minutes);
        const body = node('div'),
          hint = node('p', 'Requested: ' + row.minutes + ' minutes. You may grant a shorter duration.');
        body.append(duration, hint);
        if (
          !(await UI.open(
            'Grant temporary access?',
            row.requester +
              ' via ' +
              row.key +
              ' → ' +
              row.account +
              '@' +
              row.host +
              ' (' +
              row.address +
              ':' +
              row.port +
              '). Commands remain subject to approval policy.',
            body,
            'Grant access'
          ))
        )
          return;
        const selected = Number(minutes.value);
        if (
          current === generation &&
          requests.open &&
          Number.isInteger(selected) &&
          selected >= 1 &&
          selected <= row.minutes
        )
          void refreshRequests({ request_id: row.id, decision: 'approved', minutes: selected });
      };
      deny.onclick = () => {
        if (current === generation && requests.open) void refreshRequests({ request_id: row.id, decision: 'denied' });
      };
      actions.append(grant, deny);
      section.append(actions);
      list.append(section);
    }
  } catch (e) {
    if (current === generation) statusText.textContent = e.message;
  } finally {
    if (current === generation) {
      $('refreshRequests').disabled = false;
      nextRequests.disabled = !nextCursor;
    }
  }
}
$('openRequests').onclick = () => {
  $('openRequests').closest('details').open = false;
  // Native dialog restoration runs before the queued close event.
  $('signedIn').closest('summary').focus({ preventScroll: true });
  pageCursor = null;
  requests.showModal();
  void refreshRequests(undefined, null);
};
$('refreshRequests').onclick = () => void refreshRequests(undefined, null);
nextRequests.onclick = () => {
  if (nextCursor && requests.open) void refreshRequests(undefined, nextCursor);
};
$('closeRequests').onclick = () => requests.close();
requests.onclose = () => {
  if (!requests.open) {
    generation++;
    pageCursor = null;
    nextCursor = null;
    nextRequests.hidden = true;
    list.replaceChildren();
    statusText.textContent = '';
  }
};
