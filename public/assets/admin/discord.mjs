import { $, settingsEditor, stateLabel } from '../shared/dom.mjs';
import { UI } from '../shared/dialog.mjs';
import { api } from './state.mjs';

const closeSettings = settingsEditor('configureDiscord', () => showDiscord(discordState));
let discordState = null,
  discordBusy = false;
function discordControls() {
  const enabled = $('discordMode').value === 'enabled',
    active = !!discordState && !discordBusy;
  $('discordCommandMode').disabled = !active || !enabled || !$('discordDM').checked;
  $('discordLease').disabled = !active || !enabled || !$('discordDM').checked;
  $('discordDisclose').disabled =
    !active || !enabled || !$('discordDM').checked || $('discordCommandMode').value !== 'selected';
  $('discordMode').disabled = !active;
  $('discordFields').hidden = !enabled;
  $('discordFields').disabled = !active || !enabled;
  $('configureDiscord').disabled = discordBusy || !discordState;
  $('discordForm').querySelector('[type=submit]').disabled = !active;
  $('discordTest').disabled = !active || !discordState?.enabled;
  $('discordRemove').hidden = enabled || !discordState?.has_token;
  $('discordRemove').disabled = !active;
}
function showDiscord(state) {
  const mode = state.enabled ? 'Enabled' : state.configured ? 'Unavailable' : 'Disabled';
  $('discordSummary').replaceChildren(stateLabel(mode, 'span'));
  discordState = state;
  $('discordMode').value = state.configured ? 'enabled' : 'disabled';
  $('discordGuild').value = state.guild_id;
  $('discordChannel').value = state.channel_id;
  $('discordWeb').value = state.web_url;
  $('discordApprovers').value = state.approvers.map(a => a.discord_id + ' = ' + a.username).join('\n');
  $('discordDM').checked = state.dm_approvals === true;
  $('discordCommandMode').value = state.command_mode ?? 'selected';
  $('discordLease').checked = state.lease_approvals === true;
  $('discordDestination').checked = state.disclose_destination === true;
  $('discordCleanup').textContent =
    state.cleanup_pending || state.delivery_uncertain
      ? 'Retirement pending: ' +
        state.cleanup_pending +
        ' known messages; ' +
        state.delivery_uncertain +
        ' uncertain deliveries. Review old channels manually if credentials changed.'
      : '';
  $('discordDisclose').value = state.disclose.join('\n');
  $('discordToken').value = '';
  discordControls();
}
async function discordTask(fn) {
  if (discordBusy) return;
  discordBusy = true;
  discordControls();
  const status = $('discordStatus');
  status.classList.remove('error');
  status.textContent = 'Working…';
  try {
    status.textContent = await fn();
  } catch (error) {
    status.classList.add('error');
    status.textContent = error.message;
  } finally {
    discordBusy = false;
    discordControls();
  }
}
function loadDiscord() {
  closeSettings();
  return discordTask(async () => {
    showDiscord(await api('/api/settings/discord'));
    return discordState.enabled ? discordState.status : 'WebUI only';
  });
}
$('discordMode').onchange = discordControls;
$('discordDM').onchange = discordControls;
$('discordCommandMode').onchange = discordControls;
$('discordForm').onsubmit = e => {
  e.preventDefault();
  if (!discordState) return;
  const enabled = $('discordMode').value === 'enabled',
    data = { revision: discordState.revision, enabled };
  if (enabled) {
    data.guild_id = $('discordGuild').value.trim();
    data.channel_id = $('discordChannel').value.trim();
    data.web_url = $('discordWeb').value.trim();
    data.approvers = $('discordApprovers')
      .value.split('\n')
      .filter(v => v.trim())
      .map(v => {
        const [discord_id, username, ...rest] = v.split('=');
        return { discord_id: discord_id.trim(), username: rest.length ? '' : username?.trim() || '' };
      });
    data.dm_approvals = $('discordDM').checked;
    data.command_mode = $('discordCommandMode').value;
    data.lease_approvals = $('discordLease').checked;
    data.disclose_destination = $('discordDestination').checked;
    data.disclose = $('discordDisclose')
      .value.split('\n')
      .filter(v => v.trim());
    if ($('discordToken').value) data.token = $('discordToken').value;
  }
  $('discordToken').value = '';
  void discordTask(async () => {
    showDiscord(await api('/api/settings/discord', data));
    return 'User approval saved.';
  });
};
$('discordTest').onclick = () =>
  void discordTask(async () => {
    const result = await api('/api/settings/discord/test', { revision: discordState.revision });
    if (!result.ok) throw Error(result.error);
    return 'Discord bot and private channel validated.';
  });
$('discordRemove').onclick = async () => {
  if (
    !discordState ||
    !(await UI.confirm(
      'Remove Discord bot token?',
      'Discord delivery will remain disabled. Existing buttons cannot authorize commands.'
    ))
  )
    return;
  void discordTask(async () => {
    showDiscord(await api('/api/settings/discord', { revision: discordState.revision, enabled: false, token: null }));
    return 'Bot token removed.';
  });
};
discordControls();

export { loadDiscord };
