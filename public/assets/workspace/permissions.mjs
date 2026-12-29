import { node } from '../shared/dom.mjs';
import { UI } from '../shared/dialog.mjs';
import { parsePermissions, validName } from './file-model.mjs';

export async function askPermissions(title, info, initial, { create = false, folder = false, upload = false } = {}) {
  const body = node('div'),
    name = node('input'),
    octal = node('input'),
    grid = node('div');
  if (create) {
    name.required = true;
    name.autocomplete = 'off';
    name.setAttribute('aria-label', 'Name');
    name.oninput = () => name.setCustomValidity(validName(name.value) ? '' : 'Enter one filename without slashes.');
    const label = node('label', 'Name');
    label.append(name);
    body.append(label);
  }
  grid.className = 'permission-grid';
  const actions = ['Read', 'Write', folder ? 'Enter' : 'Execute'];
  grid.append(node('span'), ...actions.map(action => node('span', action)));
  const boxes = [];
  for (const group of ['Owner', 'Group', 'Others']) {
    grid.append(node('span', group));
    for (const action of actions) {
      const box = node('input');
      box.type = 'checkbox';
      box.setAttribute('aria-label', group + ' ' + action.toLowerCase());
      box.onchange = () => set(boxes.reduce((mode, b) => mode * 2 + Number(b.checked), 0));
      boxes.push(box);
      grid.append(box);
    }
  }
  const field = node('label', 'Octal');
  field.className = 'permission-octal';
  octal.required = true;
  octal.pattern = '0?[0-7]{3}';
  octal.inputMode = 'numeric';
  octal.maxLength = 4;
  octal.autocomplete = 'off';
  octal.title = 'Use three octal digits, for example 640 or 0640.';
  field.append(octal);
  body.append(grid, field);
  function sync() {
    const mode = parsePermissions(octal.value);
    for (const [i, box] of boxes.entries()) {
      box.disabled = mode === null;
      box.checked = mode !== null && !!(mode & (1 << (8 - i)));
    }
  }
  function set(mode) {
    octal.value = mode.toString(8).padStart(4, '0');
    sync();
  }
  octal.oninput = sync;
  set(initial);
  if (create && folder) body.append(node('small', 'The server may restrict these permissions with its umask.'));
  if (!(await UI.open(title, info, body, upload ? 'Choose file' : 'Save'))) return null;
  const mode = parsePermissions(octal.value);
  return mode === null ? null : { mode, name: name.value };
}
