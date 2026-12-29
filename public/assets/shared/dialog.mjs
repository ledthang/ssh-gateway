'use strict';
export const UI = (() => {
  const d = document.createElement('dialog');
  d.innerHTML =
    '<h2 id="dialogTitle"></h2><p id="dialogInfo"></p><form method="dialog"><div id="dialogBody"></div><div class="actions"><button value="cancel" id="dialogCancel" formnovalidate>Cancel</button><button value="ok" id="dialogOK" class="primary">OK</button></div></form>';
  d.setAttribute('aria-labelledby', 'dialogTitle');
  document.body.append(d);
  const $ = id => document.getElementById(id);
  let pending = null;
  // Native close events are queued, so an earlier close may arrive after a
  // dialog is reopened. Settle the current submit/cancel synchronously instead.
  function finish(accepted) {
    const resolve = pending;
    if (!resolve) return;
    pending = null;
    if (d.open) d.close(accepted ? 'ok' : 'cancel');
    resolve(accepted);
  }
  d.addEventListener('submit', event => {
    event.preventDefault();
    finish(event.submitter?.value === 'ok');
  });
  d.addEventListener('cancel', event => {
    event.preventDefault();
    finish(false);
  });
  d.addEventListener('close', () => {
    if (!d.open) finish(d.returnValue === 'ok');
  });
  function open(title, info, body, ok = 'OK', cancel = 'Cancel') {
    if (d.open || pending) return Promise.reject(Error('Close the current dialog first'));
    $('dialogTitle').textContent = title;
    $('dialogInfo').textContent = info;
    $('dialogBody').replaceChildren(body || document.createElement('span'));
    $('dialogOK').textContent = ok;
    $('dialogCancel').textContent = cancel;
    $('dialogCancel').hidden = !cancel;
    d.returnValue = 'cancel';
    return new Promise((resolve, reject) => {
      pending = resolve;
      try {
        d.showModal();
      } catch (error) {
        pending = null;
        reject(error);
      }
    });
  }
  async function showText(value, title, description, label) {
    const wrap = document.createElement('div'),
      input = document.createElement('textarea'),
      copy = document.createElement('button');
    input.readOnly = true;
    input.setAttribute('aria-label', label);
    input.value = value;
    copy.type = 'button';
    copy.textContent = 'Copy';
    copy.addEventListener('click', async () => {
      try {
        await navigator.clipboard.writeText(input.value);
        copy.textContent = 'Copied';
      } catch {
        input.select();
        copy.textContent = 'Select and copy manually';
      }
    });
    wrap.append(input, copy);
    try {
      await open(title, description, wrap, 'Done', '');
    } finally {
      input.value = '';
      wrap.remove();
    }
  }
  const secret = (value, title = 'Credential created') =>
    showText(value, title, 'Save this credential now. It cannot be retrieved later.', 'One-time credential');
  const publicText = (
    value,
    title = 'SSH public key',
    description = 'Copy the public key. It contains no private key material.'
  ) => showText(value, title, description, 'SSH public key');
  async function fields(title, info, items) {
    const wrap = document.createElement('div'),
      inputs = {};
    for (const item of items) {
      const label = document.createElement('label'),
        field = document.createElement('input');
      label.className = 'field';
      label.textContent = item.label;
      field.value = String(item.value ?? '');
      field.required = item.required !== false;
      field.type = item.type || 'text';
      if (item.type === 'number') {
        field.min = '1';
        field.max = '65535';
      }
      inputs[item.name] = field;
      label.append(field);
      wrap.append(label);
    }
    return (await open(title, info, wrap, 'Save'))
      ? Object.fromEntries(
          Object.entries(inputs).map(([k, v]) => [k, v.type === 'number' ? Number(v.value) : v.value.trim()])
        )
      : null;
  }
  async function input(title, info, value = '') {
    const field = document.createElement('input');
    field.value = value;
    field.required = true;
    field.setAttribute('aria-label', 'Name');
    return (await open(title, info, field, 'Save')) ? field.value.trim() : null;
  }
  function confirm(title, info) {
    return open(title, info, null, 'Confirm');
  }
  const scopeList = role =>
    role === 'admin'
      ? [
          'web:read',
          'ssh:connect',
          'sftp:read',
          'sftp:write',
          'mcp:call',
          'hosts:manage',
          'users:manage',
          'agents:manage'
        ]
      : role === 'operator'
        ? ['web:read', 'ssh:connect', 'sftp:read', 'sftp:write', 'mcp:call']
        : ['web:read'];
  const scopeNames = {
    'web:read': 'Read gateway data',
    'ssh:connect': 'Connect over SSH',
    'sftp:read': 'Read files',
    'sftp:write': 'Write files',
    'mcp:call': 'Call MCP tools',
    'hosts:manage': 'Manage hosts',
    'users:manage': 'Manage users',
    'agents:manage': 'Manage agents'
  };
  function scopes(form, allowed) {
    const target = form.querySelector('[data-scopes]');
    const selected = new Set([...target.querySelectorAll('input:checked')].map(el => el.value));
    const legend = document.createElement('legend');
    legend.textContent = 'Key permissions';
    target.replaceChildren(legend);
    for (const scope of allowed) {
      const label = document.createElement('label'),
        el = document.createElement('input');
      el.type = 'checkbox';
      el.name = 'scope';
      el.value = scope;
      el.defaultChecked = scope === 'web:read';
      el.checked = selected.size ? selected.has(scope) : el.defaultChecked;
      const name = document.createElement('span'),
        code = document.createElement('small');
      name.textContent = scopeNames[scope] || scope;
      code.textContent = scope;
      name.append(code);
      label.append(el, name);
      target.append(label);
    }
  }
  const readOnlyText = (value, title, description, label = 'Recorded value') =>
    showText(value, title, description, label);
  return { open, secret, publicText, readOnlyText, input, fields, confirm, scopes, scopeList };
})();

// Native disclosure menus retain keyboard accessibility and close outside/Escape.
document.addEventListener('click', e => {
  for (const menu of document.querySelectorAll('.account-menu[open]')) if (!menu.contains(e.target)) menu.open = false;
});
document.addEventListener('keydown', e => {
  if (e.key === 'Escape')
    for (const menu of document.querySelectorAll('.account-menu[open]')) {
      menu.open = false;
      menu.querySelector('summary').focus();
    }
});
