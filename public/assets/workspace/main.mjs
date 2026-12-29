import './shell.mjs';
import './explorer.mjs';
import './telemetry.mjs';
import './terminal.mjs';
import './files.mjs';
import './account.mjs';
import { $ } from '../shared/dom.mjs';
import { GatewayAuth } from '../shared/auth.mjs';
import { UI } from '../shared/dialog.mjs';
import { state, notice } from './state.mjs';
import { showView, updateSelection } from './shell.mjs';
import { load } from './explorer.mjs';

GatewayAuth.ready
  .then(u => {
    $('setupLink').hidden = !!u.mfa_enabled;
    $('factorEnabled').hidden = !u.mfa_enabled;
    state.role = u.role;
    $('signedIn').textContent = u.username;
    $('accountIdentity').textContent =
      u.username + ' · ' + (u.role === 'admin' ? 'Administrator' : u.role === 'viewer' ? 'Restricted' : 'User');
    for (const id of ['adminLink', 'addHost', 'emptyAddHost']) $(id).hidden = u.role !== 'admin';
    UI.scopes($('selfKeyForm'), UI.scopeList(u.role));
    updateSelection();
    if (location.hash === '#account') showView('account');
    return load();
  })
  .catch(e => notice(e.message));
