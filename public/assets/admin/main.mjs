import './console.mjs';
import { $ } from '../shared/dom.mjs';
import { GatewayAuth } from '../shared/auth.mjs';
import { adminState, notify } from './state.mjs';
import { showAdmin, initNavigation } from './navigation.mjs';
import { initEditors } from './editors.mjs';
import { refresh } from './resources.mjs';
import { refreshIdentities } from './accounts.mjs';

initEditors();
initNavigation();
$('signout').addEventListener('click', () => void GatewayAuth.logout());
GatewayAuth.ready
  .then(u => {
    adminState.currentAdminUserId = u.id;
    $('whoami').textContent = u.username;
    showAdmin(location.hash.slice(1) || 'hosts');
    return Promise.all([refresh(), refreshIdentities()]);
  })
  .catch(e => notify(e.message));
