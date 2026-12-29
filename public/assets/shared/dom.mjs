export const $ = id => document.getElementById(id);
export function node(tag, content) {
  const n = document.createElement(tag);
  if (content !== undefined) n.textContent = String(content);
  return n;
}
// Mirrors the server's hidden-character admission rule so records stored before it are not rendered deceptively.
export function visibleCommand(command) {
  return String(command ?? '').replace(
    /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}\u2800]|(?! )\p{Zs}|\p{Cs}/gu,
    c => '⟨U+' + c.codePointAt(0).toString(16).toUpperCase().padStart(4, '0') + '⟩'
  );
}
export function text(tag, value) {
  const e = document.createElement(tag);
  e.textContent = String(value ?? '');
  return e;
}

export const capabilityLabels = [
  ['ssh:connect', 'Terminal', 1],
  ['sftp:read', 'Read files', 2],
  ['sftp:write', 'Write files', 4],
  ['mcp:call', 'MCP', 8]
];
const tones = new Map([
  ...['Active', 'Enabled', 'Configured', 'Granted', 'Connected', 'Succeeded', 'Completed'].map(v => [v, 'good']),
  ...[
    'Shadow',
    'Unavailable',
    'Expired',
    'Rotating',
    'Setup required',
    'Change required',
    'Pending',
    'Queued',
    'Running'
  ].map(v => [v, 'warning']),
  ...['Disabled', 'Revoked', 'Suspended', 'Failed', 'Denied'].map(v => [v, 'danger'])
]);
export function stateLabel(value, tag = 'strong') {
  const label = text(tag, value);
  const tone = tones.get(value) || tones.get(String(value).replace(/^./, c => c.toUpperCase()));
  if (tone) label.className = 'state-label state-' + tone;
  return label;
}

// Keep the saved state visible while editing. Closing discards the draft.
export function settingsEditor(id, restore) {
  const trigger = $(id),
    form = $(trigger.getAttribute('aria-controls')),
    label = trigger.textContent;
  function close() {
    form.hidden = true;
    trigger.textContent = label;
    trigger.removeAttribute('title');
    trigger.setAttribute('aria-expanded', 'false');
  }
  trigger.onclick = () => {
    if (!form.hidden) {
      restore();
      close();
      return;
    }
    form.hidden = false;
    trigger.setAttribute('aria-expanded', 'true');
    trigger.textContent = 'Close editor';
    trigger.title = 'Close and discard unsaved changes';
    form.querySelector('select')?.focus();
  };
  return close;
}
