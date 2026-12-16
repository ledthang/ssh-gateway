import { askPermissions } from './permissions.mjs';
import { GatewayAuth } from '../shared/auth.mjs';
import { $, node } from '../shared/dom.mjs';
import { UI } from '../shared/dialog.mjs';
import { state, notice, api, hasCapability, hostFor } from './state.mjs';
import { connectedTab } from './shell.mjs';
import { fileSize, remoteJoin, sameContext, validName, MAX_SELECTION, MAX_TRANSFER_BYTES } from './file-model.mjs';
import { createFileRequests } from './file-requests.mjs';
import { renderFileCrumbs, renderFileTable, renderFileSelection } from './file-view.mjs';
let listing = null,
  loadedDir = '.',
  sort = 'name';
const chosen = new Map(),
  preview = $('textPreview');
const PREVIEW_LIMIT = 64 * 1024;
let previewFile = null;

// A pane generation cannot be revived by reopening the same session.
function captureContext() {
  const tab = connectedTab();
  return tab &&
    hasCapability(tab.identity, 'sftp:read') &&
    state.view === 'terminal' &&
    state.filesOpen &&
    state.fileSession === tab.sessionId
    ? { session: tab.sessionId, identity: tab.identity, dir: $('remoteDir').value, generation: state.browseSequence }
    : null;
}
function currentContext(context) {
  return sameContext(context, captureContext());
}
// Transfers continue after the pane moves to another terminal, so their outcome must still name the destination.
function backgroundNotice(context, message, error) {
  const account = state.identities.find(i => i.id === context.identity);
  notice(
    (account?.username ?? 'account') +
      '@' +
      (hostFor(account?.host_id)?.name ?? 'host') +
      ':' +
      context.dir +
      ': ' +
      message,
    error
  );
}
let preparing = null;
function paneBusy() {
  const context = captureContext();
  return (
    context && (requests.pendingFor(context.session) || (sameContext(context, preparing?.context) ? preparing : null))
  );
}
function uploadResult(message = '', error = false, warning = false) {
  const result = $('uploadResult');
  result.textContent = message;
  result.classList.toggle('error', error);
  result.classList.toggle('state-warning', warning);
  result.hidden = !message;
  $('fileFeedback').hidden = !message && !paneBusy();
}
function updateFileControls() {
  const context = captureContext(),
    active = !!context,
    busy = paneBusy(),
    writable = active && hasCapability(context.identity, 'sftp:write');
  for (const id of [
    'sftpReload',
    'sftpHome',
    'sftpHidden',
    'sftpParent',
    'fileEditPath',
    'upload',
    'mkdir',
    'uploadFile'
  ])
    $(id).disabled = !active || !!busy;
  $('sftpSync').disabled = !active || !!busy || chosen.size > 0;
  const loaded = !!listing && currentContext(listing.context);
  for (const id of ['newFile', 'uploadMode', 'upload', 'mkdir', 'uploadFile'])
    $(id).disabled = !writable || !loaded || !!busy;
  $('upload').title = loaded ? 'Upload to ' + loadedDir : 'Upload';
  const progress = busy && currentContext(busy.context) ? busy.progress : null,
    bar = $('fileProgress');
  $('fileFeedback').hidden = !busy && !$('uploadResult').textContent;
  $('uploadResult').hidden = !!busy || !$('uploadResult').textContent;
  $('fileActivity').hidden = !busy;
  bar.hidden = !busy;
  if (progress?.total > 0) {
    bar.max = progress.total;
    bar.value = progress.bytes;
  } else {
    bar.removeAttribute('value');
    bar.removeAttribute('max');
  }
  const percent = progress?.total > 0 ? Math.floor((100 * progress.bytes) / progress.total) + '% · ' : '';
  const rate = busy?.rate;
  const eta =
    rate && progress?.total > progress.bytes
      ? ' · ETA ' + Math.ceil((progress.total - progress.bytes) / rate) + 's'
      : '';
  const speed = rate ? ' · ' + fileSize(rate).replace(' ', '\u00a0') + '/s' + eta : '';
  const label = busy?.cancelling
    ? 'Cancelling…'
    : busy?.misses >= 3
      ? 'Gateway status unavailable. Waiting for a response…'
      : progress?.phase === 'publishing'
        ? 'Publishing file… Cancellation is no longer available.'
        : progress?.phase === 'opening'
          ? 'Opening remote file…'
          : progress
            ? (progress.phase === 'writing' ? 'SFTP written: ' : 'SFTP read: ') +
              percent +
              fileSize(progress.bytes) +
              (progress.total === null ? '' : ' / ' + fileSize(progress.total)) +
              speed
            : busy?.label || '';
  $('fileCancel').textContent = busy?.controller && !progress ? 'Stop browser upload' : 'Cancel transfer';
  if ($('fileActivity').textContent !== label) $('fileActivity').textContent = label;
  const canCancel = !!busy?.transferId && currentContext(busy.context);
  $('fileCancel').hidden = !canCancel;
  $('fileCancel').disabled = !canCancel || busy.cancelling || progress?.phase === 'publishing';
  const selected = chosen.size === 1 ? [...chosen.values()][0] : null,
    valid = active && !busy && !!selected && currentContext(selected.context);
  $('fileReadOnly').hidden = !active || writable;
  if (preview.open && (!currentContext(previewFile?.context) || selected !== previewFile || (editor && !writable)))
    closePreview();
  $('filePreview').disabled = !valid || selected.is_dir || selected.size > PREVIEW_LIMIT;
  $('fileEdit').disabled = $('filePreview').disabled || !writable;
  $('filePreview').title =
    valid && !selected.is_dir && selected.size > PREVIEW_LIMIT
      ? 'Preview requires a file of at most 64 KiB'
      : 'Read-only text preview';
  $('fileOpen').disabled = !valid || selected.is_dir;
  $('fileRename').disabled = !valid || !writable;
  $('fileDelete').disabled =
    !writable || !!busy || !chosen.size || ![...chosen.values()].every(f => currentContext(f.context));
}
const requests = createFileRequests({
  api,
  download: GatewayAuth.download,
  capture: captureContext,
  isCurrent: currentContext,
  onChange: updateFileControls,
  isVisible: () => !document.hidden
});
const sftp = requests.run;
$('fileCancel').onclick = async () => {
  try {
    await requests.cancel();
  } catch (error) {
    notice(error.message, true);
  }
};
function syncSelection() {
  state.fileSelection = chosen.size === 1 ? [...chosen.values()][0] : null;
  renderFileSelection(chosen);
  updateFileControls();
}
function setFileSelection(file) {
  chosen.clear();
  if (file && currentContext(file.context)) chosen.set(file.name, file);
  syncSelection();
}
function resetFilePane() {
  preparing = null;
  uploadResult();
  closePreview();
  listing = null;
  loadedDir = '.';
  chosen.clear();
  $('sftpHidden').setAttribute('aria-pressed', 'false');
  sort = 'name';
  $('fileCrumbs').replaceChildren();
  syncSelection();
}
function toggleFile(file, checked) {
  if (!currentContext(file.context)) return;
  if (checked) {
    if (chosen.size >= MAX_SELECTION && !chosen.has(file.name)) {
      notice('Select at most ' + MAX_SELECTION + ' entries', true);
      syncSelection();
      return;
    }
    chosen.set(file.name, file);
  } else chosen.delete(file.name);
  syncSelection();
}
function selectedFile() {
  const file = state.fileSelection;
  return file && currentContext(file.context) ? file : null;
}
function openFile() {
  const file = selectedFile();
  if (!file || paneBusy()) return;
  if (file.is_dir) {
    $('remoteDir').value = remoteJoin(file.path, file.name);
    void browse();
  } else void download(file.name);
}
$('fileOpen').onclick = () => {
  const file = selectedFile();
  if (file && !file.is_dir && !paneBusy()) void download(file.name);
};
const source = $('textPreviewSource'),
  status = $('textPreviewStatus'),
  save = $('textSave');
let editor = null,
  previewGeneration = 0;
function clearPreview() {
  previewGeneration++;
  previewFile = null;
  editor = null;
  $('textPreviewTitle').textContent = 'Read-only preview';
  $('textPreviewName').textContent = '';
  status.textContent = '';
  source.value = '';
  source.readOnly = true;
  $('textPreviewContent').hidden = $('textEditActions').hidden = true;
  save.disabled = true;
}
function closePreview() {
  clearPreview();
  if (preview.open) preview.close();
}
function dirty() {
  return editor?.initial !== undefined && source.value !== editor.initial;
}
async function requestClose(event) {
  event.preventDefault();
  const generation = previewGeneration;
  if (editor?.saving) return;
  if (dirty() && !(await UI.confirm('Discard changes?', 'Your unsaved changes will be lost.'))) return;
  if (generation === previewGeneration) closePreview();
}
let discarding = null;
function confirmDiscardDraft() {
  if (!dirty()) return Promise.resolve(true);
  discarding ??= (async () => {
    const generation = previewGeneration;
    const discard = await UI.confirm(
      'Discard changes?',
      'Switching terminal tabs closes the editor. Your unsaved changes will be lost.'
    );
    if (discard && generation === previewGeneration) closePreview();
    return discard;
  })().finally(() => {
    discarding = null;
  });
  return discarding;
}
preview.querySelector('form').addEventListener('submit', requestClose);
preview.addEventListener('cancel', requestClose);
preview.addEventListener('close', () => {
  if (!preview.open) clearPreview();
});
window.addEventListener('beforeunload', event => {
  if (dirty()) {
    event.preventDefault();
    event.returnValue = true;
  }
});
window.addEventListener('pagehide', closePreview);
document.addEventListener('visibilitychange', () => {
  if (document.hidden && editor && !dirty()) closePreview();
});
source.addEventListener('input', () => {
  if (!editor?.token) return;
  const tooLarge = new TextEncoder().encode(source.value).length > PREVIEW_LIMIT;
  save.disabled = tooLarge || !dirty();
  status.textContent = tooLarge
    ? 'File exceeds 64 KiB.'
    : (dirty() ? 'Unsaved changes. Disconnecting or losing access clears this draft. ' : '') +
      (editor.optimistic
        ? 'Concurrent changes after the final check may be overwritten. ACLs, extended attributes and hardlinks are not preserved.'
        : '');
});
$('filePreview').onclick = () => openText(false);
$('fileEdit').onclick = () => openText(true);
async function openText(edit) {
  const file = selectedFile();
  if (!file || file.is_dir || file.size > PREVIEW_LIMIT || paneBusy() || preview.open) return;
  if (edit && !hasCapability(file.context.identity, 'sftp:write')) return;
  clearPreview();
  previewFile = file;
  const generation = previewGeneration,
    path = remoteJoin(file.path, file.name);
  if (edit) editor = { path };
  $('textPreviewName').textContent = file.name;
  status.textContent = 'Loading preview…';
  preview.showModal();
  const live = () =>
    generation === previewGeneration &&
    preview.open &&
    previewFile === file &&
    selectedFile() === file &&
    currentContext(file.context);
  try {
    const result = await sftp(edit ? 'edit' : 'preview', { path });
    if (!live()) return;
    if (typeof result.text !== 'string' || result.text.length > PREVIEW_LIMIT) throw Error('Invalid preview');
    source.value = result.text;
    $('textPreviewContent').hidden = false;
    status.textContent = result.text ? '' : 'This file is empty.';
    if (!edit) return;
    $('textPreviewName').textContent = result.account + '@' + result.host + ' · ' + result.path;
    if (!result.token || !result.host || !result.account || !result.path) {
      status.textContent = 'Read-only. This server or file does not support the required save checks.';
      return;
    }
    editor = { path, token: result.token, initial: source.value, optimistic: result.optimistic === true };
    if (editor.optimistic)
      status.textContent =
        'Concurrent changes after the final check may be overwritten. ACLs, extended attributes and hardlinks are not preserved.';
    $('textPreviewTitle').textContent = 'Edit text file';
    $('textEditActions').hidden = false;
    source.readOnly = false;
    source.focus();
  } catch (error) {
    if (!live()) return;
    if (edit && error.status === 403) {
      closePreview();
      notice('File access is no longer available.', true);
      return;
    }
    status.textContent =
      error.status === 413
        ? 'This file is too large to preview. Download it instead.'
        : error.status === 415
          ? 'This file is not supported for text preview. Download it instead.'
          : 'Could not load this preview.';
  }
}
save.onclick = async () => {
  const draft = editor;
  if (!draft?.token || save.disabled || !dirty() || !currentContext(previewFile?.context) || paneBusy()) return;
  const token = draft.token;
  draft.token = null;
  draft.saving = true;
  save.disabled = source.readOnly = true;
  status.textContent = 'Saving…';
  try {
    const result = await sftp('save', { token, path: draft.path, text: source.value });
    if (editor !== draft) return;
    if (result?.ok !== true) throw Error();
    draft.initial = source.value;
    $('textPreviewTitle').textContent = 'Saved file';
    status.textContent = 'Saved. Reopen the file to edit again.';
  } catch (error) {
    if (editor !== draft) return;
    if (error.status === 403) {
      closePreview();
      notice('File access is no longer available. Check the file before retrying.', true);
      return;
    }
    status.textContent =
      error.status === 409
        ? 'File changed. Your edits were not saved. Copy them before reopening.'
        : [400, 413, 415, 501].includes(error.status)
          ? 'Save refused. Copy your changes and reopen the file.'
          : 'Save outcome unknown. Reopen the file and verify its contents before editing again.';
  } finally {
    draft.saving = false;
    if (editor === draft) $('textEditActions').hidden = true;
  }
};
$('fileRename').onclick = async () => {
  const file = selectedFile();
  if (!file || paneBusy()) return;
  const name = await UI.input('Rename', 'Choose a new name for ' + file.name, file.name);
  if (file !== selectedFile()) return notice('Connection or directory changed; try again.', true);
  if (!validName(name) || name === file.name) return;
  try {
    await sftp('rename', { path: remoteJoin(file.path, file.name), to: remoteJoin(file.path, name) });
    if (currentContext(file.context)) await browse();
  } catch (e) {
    if (currentContext(file.context)) notice(e.message, true);
  }
};
$('fileDelete').onclick = async () => {
  const items = [...chosen.values()],
    context = captureContext();
  if (!items.length || !currentContext(context) || paneBusy()) return;
  const label = items.length === 1 ? 'Delete ' + items[0].name + '?' : 'Delete ' + items.length + ' entries?';
  if (
    !(await UI.confirm(
      label,
      'Remove ' + items.map(f => f.name).join(', ') + '. Only files and empty directories; cannot be undone.'
    ))
  )
    return;
  if (!currentContext(context) || items.length !== chosen.size || items.some(f => chosen.get(f.name) !== f))
    return notice('Selection or directory changed; try again.', true);
  let done = 0,
    failure = '';
  for (const file of items) {
    if (!currentContext(context)) {
      failure = 'Context changed';
      break;
    }
    try {
      await sftp('remove', { path: remoteJoin(file.path, file.name), is_dir: file.is_dir });
      done++;
    } catch (e) {
      failure = e.message;
      break;
    }
  }
  if (currentContext(context)) {
    await browse();
    notice(
      failure
        ? 'Deleted ' + done + ' of ' + items.length + ': ' + failure
        : 'Deleted ' + done + ' ' + (done === 1 ? 'entry' : 'entries'),
      !!failure
    );
  }
};
function renderCrumbs(context) {
  if (!currentContext(context)) return;
  renderFileCrumbs(context.dir, target => {
    if (!currentContext(context) || paneBusy()) return;
    $('remoteDir').value = target;
    void browse();
  });
}
function renderListing() {
  if (!listing || !currentContext(listing.context)) return;
  renderFileTable(listing.entries, chosen, $('sftpHidden').getAttribute('aria-pressed') === 'true', sort, {
    permissions,
    writable: hasCapability(listing.context.identity, 'sftp:write'),
    select: setFileSelection,
    changeSort: column => {
      sort = sort === column ? (column === 'name' ? 'name-desc' : 'size-asc') : column;
      setFileSelection(null);
      renderListing();
    },
    toggle: toggleFile,
    open: file => {
      setFileSelection(file);
      openFile();
    }
  });
  syncSelection();
}
async function browse(uploadMessage = '', cleanupPending = false) {
  const context = captureContext();
  if (!context) return;
  uploadResult(uploadMessage, false, cleanupPending);
  const selected = context.session,
    requested = context.dir;
  const previous = requests.pendingFor(selected);
  if (previous) {
    $('files').replaceChildren(node('p', 'Waiting for the current file operation…'));
    try {
      await previous.done;
    } catch {
      /* The initiating operation owns its error. */
    }
    if (!currentContext(context)) return;
    if (requests.pendingFor(selected)) return;
  }
  const sequence = ++state.browseSequence;
  listing = null;
  setFileSelection(null);
  renderCrumbs(captureContext());
  try {
    $('files').replaceChildren(node('p', 'Loading files…'));
    const result = await sftp('list');
    if (
      sequence !== state.browseSequence ||
      selected !== connectedTab()?.sessionId ||
      requested !== $('remoteDir').value
    )
      return;
    $('remoteDir').value = result.path;
    const context = captureContext();
    if (!context) return;
    loadedDir = result.path;
    const limit = Math.min(result.transfer_limit ?? 10 * 2 ** 30, MAX_TRANSFER_BYTES);
    $('fileLimit').textContent = limit / 2 ** 30 + ' GiB max per file';
    listing = {
      context,
      limit,
      entries: result.entries
        .filter(entry => validName(entry.name))
        .map(entry => ({ ...entry, path: result.path, context }))
    };
    renderCrumbs(context);
    renderListing();
    notice('Files: ' + result.path);
  } catch (error) {
    if (
      sequence !== state.browseSequence ||
      selected !== connectedTab()?.sessionId ||
      requested !== $('remoteDir').value
    )
      return;
    $('files').replaceChildren(node('p', 'Could not load directory: ' + error.message));
    notice('SFTP: ' + error.message, true);
  }
}
async function download(name) {
  const context = captureContext();
  if (!context || !validName(name)) return;
  try {
    await sftp('download', { path: remoteJoin(context.dir, name) });
    if (!currentContext(context)) backgroundNotice(context, 'Downloaded ' + name);
  } catch (e) {
    const error = e.message !== 'File transfer cancelled';
    if (currentContext(context)) notice(e.message, error);
    else backgroundNotice(context, 'Download of ' + name + ' failed: ' + e.message, error);
  }
}
$('fileEditPath').onclick = async () => {
  const context = captureContext();
  if (!context || paneBusy()) return;
  const dir = await UI.input('Remote directory', 'Enter a remote directory path.', context.dir);
  if (dir && currentContext(context) && !paneBusy()) navigateTo(dir);
};
function navigateTo(dir) {
  if (!captureContext() || paneBusy()) return;
  $('remoteDir').value = dir;
  void browse();
}
const bashDirectoryHook = `__gateway_osc7() {
  python3 -c 'import os, urllib.parse; print("\\033]7;file://" + urllib.parse.quote_from_bytes(os.getcwdb()) + "\\007", end="")'
}
if [[ " \${PROMPT_COMMAND[*]} " != *" __gateway_osc7 "* ]]; then
  PROMPT_COMMAND+=(__gateway_osc7)
fi`;
$('sftpSync').onclick = () => {
  if (!captureContext() || paneBusy() || chosen.size || document.querySelector('dialog[open]')) return;
  const dir = connectedTab().cwd;
  if (!dir)
    return UI.readOnlyText(
      bashDirectoryHook,
      'Set up terminal directory sync',
      'No OSC 7 directory received. For Bash 5.1+ with Python 3, copy and run this in the remote terminal, then retry sync. To keep it after reconnecting, add the same block to ~/.bashrc. For other shells, use Edit remote path.',
      'Bash directory hook'
    );
  navigateTo(dir);
};
$('sftpHome').addEventListener('click', () => navigateTo('.'));
$('sftpReload').addEventListener('click', () => navigateTo(loadedDir));
$('sftpHidden').addEventListener('click', () => {
  if (!captureContext() || paneBusy()) return;
  const toggle = $('sftpHidden');
  toggle.setAttribute('aria-pressed', String(toggle.getAttribute('aria-pressed') !== 'true'));
  setFileSelection(null);
  renderListing();
});
$('sftpParent').addEventListener('click', () => navigateTo(remoteJoin($('remoteDir').value, '..')));
function canWrite(context) {
  return (
    currentContext(context) &&
    listing?.context === context &&
    hasCapability(context.identity, 'sftp:write') &&
    !paneBusy()
  );
}
async function permissions(file) {
  const { context, name, mode } = file;
  if (!canWrite(context)) return;
  const path = remoteJoin(context.dir, name);
  const result = await askPermissions('Permissions', path, mode & 0o777, { folder: file.is_dir });
  if (!result || result.mode === (mode & 0o777)) return;
  if (!canWrite(context)) return notice('Connection or directory changed. Refresh Files.', true);
  try {
    await sftp('chmod', { path, mode: result.mode, expected_mode: mode });
    if (currentContext(context)) await browse();
  } catch (error) {
    if (currentContext(context)) notice(error.message, true);
  }
}
async function createItem(folder) {
  const context = listing?.context;
  if (!context || !canWrite(context)) return;
  const result = await askPermissions(folder ? 'New folder' : 'New file', context.dir, folder ? 0o755 : 0o600, {
    create: true,
    folder
  });
  if (!result) return;
  if (!canWrite(context)) return notice('Connection or directory changed. Refresh Files.', true);
  const { name, mode } = result;
  if (!validName(name)) return;
  if (!folder) return sendFile(new globalThis.File([], name), context, mode, true);
  try {
    await sftp('mkdir', { path: remoteJoin(context.dir, name), mode });
    if (currentContext(context)) await browse();
  } catch (error) {
    if (currentContext(context)) notice(error.message, true);
  }
}
$('mkdir').onclick = () => createItem(true);
$('newFile').onclick = () => createItem(false);
let picker = null;
async function pickFile(custom) {
  const context = listing?.context;
  if (!context || !canWrite(context)) return;
  const result = custom ? await askPermissions('Upload with permissions', context.dir, 0o600, { upload: true }) : {};
  if (!result || !canWrite(context)) return;
  picker = { context, mode: result.mode };
  $('uploadFile').click();
}
$('upload').onclick = () => pickFile(false);
$('uploadMode').onclick = () => pickFile(true);
$('uploadFile').addEventListener('change', () => {
  const file = $('uploadFile').files[0],
    selected = picker;
  picker = null;
  $('uploadFile').value = '';
  if (file) void sendFile(file, selected?.context, selected?.mode);
});
async function sendFile(file, context, mode, creating = false) {
  if (!currentContext(context) || listing?.context !== context || !validName(file.name))
    return notice('Connection or directory changed; retry the upload.', true);
  if (paneBusy()) return;
  if (file.size > listing.limit) {
    const message =
      'File too large. Limit: ' +
      listing.limit / 2 ** 30 +
      ' GiB per file. ' +
      file.name +
      ' (' +
      file.size.toLocaleString() +
      ' bytes) was not uploaded.';
    uploadResult(message, true);
    notice(message, true);
    return;
  }
  uploadResult();
  preparing = { context, label: 'Preparing ' + file.name + '…' };
  let dispatched = false;
  updateFileControls();
  try {
    preparing = null;
    dispatched = true;
    const result = await sftp('upload', { path: remoteJoin(context.dir, file.name), file, mode });
    if (result?.ok !== true) throw Error('Upload acknowledgement missing');
    const warning =
      result.mode_unconfirmed === true
        ? 'File created. Verify permissions before use. Do not upload again.' +
          (result.cleanup_pending ? ' Staging cleanup is pending.' : '') +
          ' File: ' +
          file.name
        : result.cleanup_pending === true
          ? 'Uploaded successfully. Staging file cleanup is pending. Check the destination before removing any temporary file. Do not upload again. File: ' +
            file.name
          : null;
    const message = warning ?? (creating ? 'Created ' : 'Uploaded ') + file.name + ' (' + fileSize(file.size) + ')';
    if (currentContext(context)) await browse(message, !!warning);
    else backgroundNotice(context, message, !!warning);
  } catch (e) {
    const cancelled = e.message === 'File transfer cancelled',
      current = currentContext(context);
    if (e.localAbort) {
      if (current) {
        uploadResult(e.message, false, true);
        notice(e.message, true);
      } else backgroundNotice(context, e.message, true);
      return;
    }
    const uncertain =
      dispatched &&
      (!e.status ||
        e.message.startsWith('Upload outcome unknown.') ||
        /^HTTP (?:5\d\d)$/.test(e.message) ||
        e.message === 'Internal server error');
    const message =
      e.status === 413
        ? 'HTTP 413. Upload too large. Check the gateway and reverse proxy body limits.'
        : uncertain
          ? 'Upload outcome unknown. Refresh and inspect the destination before retrying. File: ' + file.name
          : cancelled
            ? e.message
            : 'Upload failed: ' + e.message;
    if (current) {
      uploadResult(message, !cancelled && !uncertain, uncertain);
      notice(message, !cancelled);
    } else backgroundNotice(context, message, !cancelled);
  } finally {
    if (preparing?.context === context) {
      preparing = null;
      updateFileControls();
    }
  }
}

export { setFileSelection, browse, resetFilePane, updateFileControls, dirty as draftChanged, confirmDiscardDraft };
