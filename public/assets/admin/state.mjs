import { $ } from '../shared/dom.mjs';
import { GatewayAuth } from '../shared/auth.mjs';

const adminState = {
  currentAdminUserId: null,
  identitiesLoaded: false,
  adminView: 'hosts',
  latestState: { hosts: [], identities: [], agents: [], grants: [], leases: [], jobs: [], audit: [] },
  latestUsers: [],
  latestGroups: [],
  latestMembers: [],
  latestGrants: [],
  selectedKeyOwner: null,
  selectedHostId: null,
  selectedUserId: null,
  selectedGroupId: null,
  selectedKeyId: null,
  detailTab: 'overview',
  loaded: false,
  keysLoadedFor: null,
  userKeys: [],
  editorForm: null,
  editorBusy: false
};
const editor = $('editorDialog'),
  setupDialog = $('setupDialog'),
  rowDialog = $('rowDialog');
function notify(v, error = false) {
  $('notice').textContent = String(v || '');
  $('notice').classList.toggle('error', error);
  if (editor.open) {
    $('editorError').textContent = error ? String(v || '') : '';
    $('editorError').hidden = !error || !v;
  }
}
async function api(route, data) {
  return GatewayAuth.request(route, data);
}

export { adminState, editor, setupDialog, rowDialog, notify, api };
