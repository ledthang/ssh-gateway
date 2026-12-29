import { $, node } from '../shared/dom.mjs';
import { fileSize, visibleEntries, permissionText } from './file-model.mjs';

// Rendering is side-effect free with respect to SSH. Every interaction is
// delegated to the controller, which checks current session and context.
export function renderFileCrumbs(dir, navigate) {
  const nav = $('fileCrumbs');
  nav.replaceChildren();
  const absolute = dir.startsWith('/'),
    parts = dir.split('/').filter(s => s && s !== '.');
  let current = absolute ? '/' : '.';
  const add = (label, target) => {
    const button = node('button', label);
    button.type = 'button';
    button.addEventListener('click', () => navigate(target));
    nav.append(button);
  };
  add(absolute ? '/' : '.', current);
  for (const part of parts) {
    if (current !== '/') nav.append(node('span', '/'));
    current = current === '.' ? part : current === '/' ? '/' + part : current + '/' + part;
    add(part, current);
  }
}

export function renderFileSelection(chosen) {
  const file = chosen.size === 1 ? [...chosen.values()][0] : null;
  const deleteLabel = chosen.size > 1 ? 'Delete (' + chosen.size + ')' : 'Delete';
  $('fileDelete').setAttribute('aria-label', deleteLabel);
  $('fileDelete').title = deleteLabel;
  $('fileSelection').textContent =
    chosen.size > 1
      ? chosen.size + ' selected'
      : file
        ? file.name + (file.is_dir ? ' · Folder' : ' · ' + fileSize(file.size))
        : 'No file selected';
  for (const row of $('files').querySelectorAll('tr[data-file]')) {
    const active = chosen.has(row.dataset.file);
    row.classList.toggle('selected-file', active);
    row.querySelector('button')?.setAttribute('aria-pressed', String(active));
    const check = row.querySelector('input');
    if (check) check.checked = active;
  }
}

export function renderFileTable(
  entries,
  chosen,
  showHidden,
  sort,
  { select, toggle, open, changeSort, permissions, writable }
) {
  const root = $('files'),
    focused = document.activeElement;
  const focusedSort = root.contains(focused) ? focused.dataset.fileSort : null;
  root.replaceChildren();
  let restoreFocus = null;
  const visible = visibleEntries(entries, '', sort, showHidden);
  const table = node('table'),
    head = node('tr'),
    selection = node('th');
  selection.setAttribute('aria-label', 'Selection');
  head.append(selection);
  for (const [column, label] of [
    ['name', 'Name'],
    ['size', 'Size']
  ]) {
    const th = node('th'),
      active = sort === column || sort === column + '-desc' || sort === column + '-asc';
    const ascending = sort === 'name' || sort === 'size-asc';
    if (active) th.setAttribute('aria-sort', ascending ? 'ascending' : 'descending');
    const button = node('button', label + (active ? (ascending ? ' ↑' : ' ↓') : ''));
    button.type = 'button';
    button.className = 'file-sort';
    button.setAttribute('aria-label', 'Sort by ' + label.toLowerCase());
    button.onclick = () => changeSort(column);
    button.dataset.fileSort = column;
    if (focusedSort === column) restoreFocus = button;
    th.append(button);
    head.append(th);
  }
  head.append(node('th', 'Permissions'));
  table.append(head);
  for (const file of visible) {
    const row = node('tr'),
      name = node('td'),
      filename = node('button'),
      cell = node('td'),
      check = node('input');
    row.dataset.file = file.name;
    check.type = 'checkbox';
    check.setAttribute('aria-label', 'Select ' + file.name);
    check.checked = chosen.has(file.name);
    check.addEventListener('change', () => toggle(file, check.checked));
    cell.append(check);
    filename.className = 'file-name';
    filename.type = 'button';
    filename.setAttribute('aria-pressed', 'false');
    const icon = node('span');
    icon.className = 'file-symbol ' + (file.is_dir ? 'folder-symbol' : 'document-symbol');
    icon.setAttribute('aria-hidden', 'true');
    filename.append(icon, node('span', file.name));
    filename.title = file.name;
    filename.addEventListener('click', () => (file.is_dir ? open(file) : select(file)));
    filename.addEventListener('dblclick', () => {
      if (!file.is_dir) open(file);
    });
    filename.addEventListener('keydown', event => {
      if (event.key === 'Enter') {
        event.preventDefault();
        file.is_dir ? open(file) : select(file);
      }
    });
    row.addEventListener('click', event => {
      if (!event.target.closest('button,input')) select(file);
    });
    name.append(filename);
    const rights = node('td'),
      mode = file.mode;
    const editable = writable && [0o100000, 0o040000].includes(mode & 0o170000) && !(mode & 0o7000);
    const value = node(editable ? 'button' : 'span', permissionText(mode));
    value.className = 'file-mode';
    if (mode) value.title = (mode & 0o7777).toString(8).padStart(4, '0');
    if (editable) {
      value.type = 'button';
      value.title += ' · Change permissions';
      value.setAttribute('aria-label', 'Change permissions ' + value.textContent);
      value.onclick = () => permissions(file);
    }
    rights.append(value);
    row.append(cell, name, node('td', file.is_dir ? '—' : fileSize(file.size)), rights);
    table.append(row);
  }
  if (!visible.length) root.append(node('p', entries.length ? 'No matching entries.' : 'This directory is empty.'));
  root.append(table);
  restoreFocus?.focus({ preventScroll: true });
}
