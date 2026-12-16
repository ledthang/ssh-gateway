// Search only the existing xterm buffer. Positions are terminal cells, not UTF-16
// offsets: wide characters and combined glyphs can occupy different widths.
export function* terminalMatches(buffer, cols, query) {
  if (!query) return;
  let value = '',
    starts = [],
    ends = [];
  for (let row = 0; row < buffer.length; row++) {
    const line = buffer.getLine(row);
    if (!line) continue;
    const wrapped = buffer.getLine(row + 1)?.isWrapped;
    const limit = wrapped ? cols : line.translateToString(true).length === 0 ? 0 : cols;
    for (let col = 0; col < limit; col++) {
      const cell = line.getCell(col),
        width = cell?.getWidth();
      if (!width) continue;
      // A wide glyph that wraps can leave an unused final cell.
      if (
        wrapped &&
        col === cols - 1 &&
        !cell.getChars() &&
        buffer
          .getLine(row + 1)
          ?.getCell(0)
          ?.getWidth() === 2
      )
        continue;
      const chars = cell.getChars() || ' ';
      value += chars;
      for (let i = 0; i < chars.length; i++) {
        starts.push(row * cols + col);
        ends.push(row * cols + col + width);
      }
    }
    if (wrapped) continue;
    value = value.trimEnd();
    for (let offset = value.indexOf(query); offset !== -1; offset = value.indexOf(query, offset + query.length)) {
      const start = starts[offset],
        end = ends[offset + query.length - 1];
      yield { position: start, col: start % cols, row: Math.floor(start / cols), length: end - start };
    }
    value = '';
    starts = [];
    ends = [];
  }
}

export function createTerminalFind({ state, available }) {
  const button = document.getElementById('terminalFind'),
    bar = document.getElementById('terminalFindBar');
  const input = document.getElementById('terminalFindInput'),
    status = document.getElementById('terminalFindStatus');
  const previous = document.getElementById('terminalFindPrevious'),
    next = document.getElementById('terminalFindNext');
  let target = null,
    index = -1,
    selected = false,
    frame = 0;
  function active() {
    const tab = state.tabs.get(state.current);
    return state.view === 'terminal' && tab && !tab.serial && available(tab) ? tab : null;
  }
  function close(restore = false) {
    if (frame) cancelAnimationFrame(frame);
    frame = 0;
    const tab = target;
    if (selected) tab?.terminal.clearSelection();
    target = null;
    index = -1;
    selected = false;
    input.value = '';
    status.textContent = '';
    previous.disabled = next.disabled = true;
    bar.hidden = true;
    button.setAttribute('aria-expanded', 'false');
    if (restore && tab && active() === tab) tab.terminal.focus();
  }
  function sync() {
    const tab = active();
    if (target && target !== tab) close();
    button.hidden = !tab;
  }
  function search(direction = 0, reset = false, scroll = true) {
    if (!target || active() !== target) {
      close();
      return;
    }
    const { terminal } = target,
      query = input.value;
    let count = 0,
      first = null,
      last = null,
      found = null;
    const desired = reset || index < 0 ? 0 : Math.max(0, index + direction);
    for (const match of terminalMatches(terminal.buffer.active, terminal.cols, query)) {
      if (!first) first = match;
      if (count === desired) found = match;
      last = match;
      count++;
    }
    if (selected) terminal.clearSelection();
    selected = false;
    if (count) {
      if (!reset && direction < 0 && index === 0) {
        found = last;
        index = count - 1;
      } else if (found) index = desired;
      else if (direction > 0) {
        found = first;
        index = 0;
      } else {
        found = last;
        index = count - 1;
      }
      terminal.select(found.col, found.row, found.length);
      if (scroll) terminal.scrollToLine(found.row);
      selected = true;
    } else index = -1;
    status.textContent = query ? (count ? index + 1 + ' / ' + count : 'No matches') : '';
    previous.disabled = next.disabled = !count;
  }
  function open() {
    const tab = active();
    if (!tab) return;
    if (target !== tab) {
      close();
      target = tab;
    }
    bar.hidden = false;
    button.setAttribute('aria-expanded', 'true');
    input.focus();
    input.select();
  }
  function changed(tab) {
    if (target !== tab || !input.value || frame) return;
    frame = requestAnimationFrame(() => {
      frame = 0;
      if (target === tab) search(0, false, false);
    });
  }
  button.onclick = () => {
    if (target) close(true);
    else open();
  };
  input.addEventListener('input', () => search(0, true));
  previous.onclick = () => search(-1);
  next.onclick = () => search(1);
  document.getElementById('terminalFindClose').onclick = () => close(true);
  bar.addEventListener('keydown', event => {
    if (event.key === 'Escape') {
      event.preventDefault();
      event.stopPropagation();
      close(true);
    } else if (event.target === input && event.key === 'Enter') {
      event.preventDefault();
      event.stopPropagation();
      search(event.shiftKey ? -1 : 1);
    }
  });
  window.addEventListener(
    'keydown',
    event => {
      if (
        !active() ||
        document.querySelector('dialog[open]') ||
        !(event.ctrlKey || event.metaKey) ||
        event.altKey ||
        !event.shiftKey ||
        event.key.toLowerCase() !== 'f'
      )
        return;
      event.preventDefault();
      event.stopImmediatePropagation();
      open();
    },
    true
  );
  return {
    sync,
    changed,
    clear: tab => {
      if (target === tab) close();
    }
  };
}
