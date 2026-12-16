function remoteJoin(dir, name) {
  if (name === '..') {
    if (dir === '/' || dir === '.') return dir === '/' ? '/' : '..';
    if (/^(?:\.\.\/)*\.\.$/.test(dir)) return dir + '/..';
    return dir.replace(/\/?[^/]+\/?$/, '') || (dir.startsWith('/') ? '/' : '.');
  }
  if (dir === '.' || dir === '') return name;
  return (dir.endsWith('/') ? dir : dir + '/') + name;
}
function sameContext(a, b) {
  return !!(a && b && a.session === b.session && a.dir === b.dir && a.generation === b.generation);
}
const validName = name =>
  typeof name === 'string' && !!name && name !== '.' && name !== '..' && !/[\/\0\r\n]/.test(name);
function fileSize(n) {
  if (n < 1024) return n + ' B';
  if (n < 1024 * 1024) return (n / 1024).toFixed(1) + ' KiB';
  return (n / (1024 * 1024)).toFixed(1) + ' MiB';
}
const MAX_SELECTION = 20,
  MAX_TRANSFER_BYTES = 2 ** 40;
function visibleEntries(entries, filter, sort, showHidden = false) {
  const query = filter.toLowerCase();
  const compare = (a, b) => {
    const byName = () => a.name.localeCompare(b.name);
    switch (sort) {
      case 'size':
        return b.size - a.size || byName();
      case 'size-asc':
        return a.size - b.size || byName();
      case 'modified':
        return b.mtime - a.mtime || byName();
      case 'name-desc':
        return b.name.localeCompare(a.name);
      default:
        return byName();
    }
  };
  return entries
    .filter(f => (showHidden || !f.name.startsWith('.')) && f.name.toLowerCase().includes(query))
    .sort((a, b) => Number(b.is_dir) - Number(a.is_dir) || compare(a, b));
}
export { remoteJoin, sameContext, validName, fileSize, visibleEntries, MAX_SELECTION, MAX_TRANSFER_BYTES };

// Parse the original URI before any URL normalization can erase dot segments.
export function terminalDirectory(uri, address) {
  if (typeof uri !== 'string' || uri.length > 8192) return null;
  const match = /^file:\/\/([a-zA-Z0-9._-]*|\[[a-fA-F0-9:.]+\])(\/[^?#\\\s]*)$/u.exec(uri);
  if (!match || /%2f/i.test(match[2])) return null;
  const host = match[1].replace(/^\[|\]$/g, '');
  if (host && host.toLowerCase() !== address.toLowerCase()) return null;
  let path;
  try {
    path = decodeURIComponent(match[2]);
  } catch {
    return null;
  }
  if (
    path.length > 2048 ||
    path.includes('//') ||
    path.split('/').some(part => part === '.' || part === '..') ||
    /[\p{Cc}\p{Cs}\\\u202a-\u202e\u2066-\u2069]/u.test(path)
  )
    return null;
  return path;
}

export function trackDirectory(tab, live, write = (data, done) => tab.terminal.write(data, done)) {
  tab.cwd = null;
  tab.cwdHandler?.dispose();
  // Queue CAN behind old writes to cancel partial OSC sequences on reconnect.
  return write('\x18', () => {
    if (!live()) return;
    tab.cwdHandler = tab.terminal.parser.registerOscHandler(7, uri => {
      if (live()) tab.cwd = terminalDirectory(uri, tab.address);
      return true;
    });
  });
}

export function permissionText(mode) {
  if (!Number.isInteger(mode) || !mode) return '—';
  const chars = Array.from('rwxrwxrwx', (ch, i) => (mode & (1 << (8 - i)) ? ch : '-'));
  for (const [bit, index, symbol] of [
    [0o4000, 2, 's'],
    [0o2000, 5, 's'],
    [0o1000, 8, 't']
  ]) {
    if (mode & bit) chars[index] = chars[index] === 'x' ? symbol : symbol.toUpperCase();
  }
  return chars.join('');
}
export function parsePermissions(text) {
  return /^0?[0-7]{3}$/.test(text) ? Number.parseInt(text, 8) : null;
}
