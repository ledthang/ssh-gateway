// Slots hold tab IDs, never SSH connections or terminal buffers. Selecting an
// off-grid tab replaces the focused slot without disturbing the other panes.
export function arrange(ids, slots, current, previous, count) {
  const available = new Set(ids);
  const visible = slots.filter(id => available.has(id)).slice(0, count);
  if (!available.has(current)) return visible;
  if (!visible.includes(current)) {
    const replace = visible.indexOf(previous);
    if (visible.length < count) visible.push(current);
    else visible[replace < 0 ? visible.length - 1 : replace] = current;
  }
  for (const id of ids) {
    if (visible.length >= count) break;
    if (!visible.includes(id)) visible.push(id);
  }
  return visible;
}

function divider(area, vertical) {
  const bar = document.createElement('div');
  const axis = vertical ? 'columns' : 'rows';
  bar.className = 'pane-divider ' + axis;
  bar.tabIndex = 0;
  bar.hidden = true;
  bar.setAttribute('role', 'separator');
  bar.setAttribute('aria-label', 'Resize terminal ' + axis);
  bar.setAttribute('aria-orientation', vertical ? 'vertical' : 'horizontal');
  bar.setAttribute('aria-valuemin', '25');
  bar.setAttribute('aria-valuemax', '75');
  bar.title = 'Drag to resize. Double-click to reset.';
  let value = 50;
  function set(next) {
    value = Math.max(25, Math.min(75, Math.round(next)));
    bar.setAttribute('aria-valuenow', String(value));
    area.style.setProperty('--pane-' + axis, value + '%');
  }
  bar.onpointerdown = event => {
    if (event.button !== 0) return;
    event.preventDefault();
    bar.setPointerCapture(event.pointerId);
  };
  bar.onpointermove = event => {
    if (bar.hidden || !bar.hasPointerCapture(event.pointerId)) return;
    const { left, top, width, height } = area.getBoundingClientRect();
    if (width && height) set(100 * (vertical ? (event.clientX - left) / width : (event.clientY - top) / height));
  };
  bar.ondblclick = () => set(50);
  bar.onkeydown = event => {
    const less = vertical ? 'ArrowLeft' : 'ArrowUp',
      more = vertical ? 'ArrowRight' : 'ArrowDown';
    if (![less, more, 'Home', 'End', 'Enter'].includes(event.key)) return;
    event.preventDefault();
    if (event.key === less || event.key === more) set(value + (event.key === less ? -5 : 5));
    else set(event.key === 'Home' ? 25 : event.key === 'End' ? 75 : 50);
  };
  set(50);
  area.append(bar);
  return bar;
}

export function createTerminalLayout({ state, activate, resizeTab }) {
  const area = document.getElementById('terminalArea'),
    controls = document.getElementById('terminalLayout');
  const narrow = window.matchMedia('(max-width:760px)');
  let count = 1,
    slots = [],
    previous = null,
    shown = [];
  const buttons = [...controls.querySelectorAll('button')];
  const columns = divider(area, true),
    rows = divider(area, false);
  let dragged = null,
    target = null;
  function highlight(next) {
    if (next === target) return;
    target?.classList.remove('pane-drop');
    target = next;
    target?.classList.add('pane-drop');
  }
  function cancelDrag() {
    dragged = null;
    highlight(null);
  }
  function dragSource(element, id) {
    element.draggable = true;
    element.addEventListener('dragstart', event => {
      if (shown.length < 2 || state.view !== 'terminal' || state.tabs.get(id)?.serial || !state.tabs.has(id)) {
        event.preventDefault();
        return;
      }
      dragged = id;
      event.dataTransfer.effectAllowed = 'move';
      event.dataTransfer.setData('application/x-terminal-pane', 'move');
    });
    element.addEventListener('dragend', cancelDrag);
  }
  function destination(container, id) {
    const valid = () =>
      dragged !== null && dragged !== id && state.tabs.has(dragged) && shown.includes(id) && shown.length > 1;
    container.addEventListener('dragover', event => {
      if (!valid()) return;
      event.preventDefault();
      event.dataTransfer.dropEffect = 'move';
      highlight(container);
    });
    container.addEventListener('dragleave', event => {
      if (target === container && !container.contains(event.relatedTarget)) highlight(null);
    });
    container.addEventListener('drop', event => {
      if (!valid()) return;
      event.preventDefault();
      const source = dragged,
        from = slots.indexOf(source),
        to = slots.indexOf(id);
      cancelDrag();
      if (to < 0) return;
      if (from >= 0) slots[from] = id;
      slots[to] = source;
      activate(source);
    });
  }
  function fit(tab) {
    if (state.view !== 'terminal' || !tab.container.clientWidth || !tab.container.clientHeight) return;
    tab.fit.fit();
    resizeTab(tab);
  }
  const observer = new ResizeObserver(entries => {
    for (const { target } of entries) {
      const tab = state.tabs.get(target.dataset.tabId);
      if (tab?.container === target) fit(tab);
    }
  });
  function sshIds() {
    return [...state.tabs].filter(([, tab]) => !tab.serial).map(([id]) => id);
  }
  function render() {
    const ssh = sshIds();
    const current = state.current,
      serial = state.tabs.get(current)?.serial;
    cancelDrag();
    count = Math.max(1, Math.min(count, ssh.length));
    controls.hidden = !!serial || narrow.matches || ssh.length < 2;
    for (const button of buttons) {
      const size = Number(button.dataset.layout);
      button.disabled = size > ssh.length;
      button.setAttribute('aria-pressed', String(count === size));
    }
    if (!serial) {
      slots = arrange(ssh, slots, current, previous, count);
      previous = current;
    }
    const split = !serial && !narrow.matches && count > 1;
    shown = split ? slots : current ? [current] : [];
    area.dataset.panes = String(shown.length);
    columns.hidden = shown.length < 2;
    rows.hidden = shown.length < 3;
    for (const [id, tab] of state.tabs) {
      const index = shown.indexOf(id),
        active = id === current,
        visible = index >= 0;
      const { container, header, terminal } = tab;
      container.style.display = visible ? 'block' : 'none';
      container.classList.toggle('active', active);
      container.style.order = String(index);
      container.classList.toggle('full-row', shown.length === 3 && index === 2);
      terminal.textarea.tabIndex = active ? 0 : -1;
      if (!header) continue;
      header.hidden = !split || !visible;
      if (header.hidden) continue;
      const label = tab.label + (tab.sessionNumber === 1 ? ' #1' : '');
      const button = header.firstElementChild;
      button.textContent = label;
      button.title = 'Focus ' + label + ' (Alt+Shift+' + (index + 1) + '). Drag to swap panes.';
      button.setAttribute('aria-pressed', String(active));
      header.children[1].textContent = tab.status;
      header.children[1].classList.toggle('error', tab.status === 'Failed' || tab.status === 'Disconnected');
      header.lastElementChild.hidden = active;
    }
  }
  function attach(id, container, serial) {
    container.dataset.tabId = id;
    observer.observe(container);
    if (serial) return null;
    const header = document.createElement('div'),
      focus = document.createElement('button');
    const status = document.createElement('span'),
      swap = document.createElement('button');
    header.className = 'pane-heading';
    focus.type = swap.type = 'button';
    focus.onclick = () => activate(id);
    swap.textContent = '⇄';
    swap.title = 'Swap with focused pane';
    swap.setAttribute('aria-label', swap.title);
    swap.onclick = () => {
      const a = slots.indexOf(state.current),
        b = slots.indexOf(id);
      if (a < 0 || b < 0) return;
      [slots[a], slots[b]] = [slots[b], slots[a]];
      activate(state.current);
    };
    dragSource(header, id);
    destination(container, id);
    header.append(focus, status, swap);
    container.append(header);
    container.addEventListener(
      'pointerdown',
      event => {
        if (
          event.button !== 0 ||
          header.contains(event.target) ||
          !shown.includes(id) ||
          state.current === id ||
          state.view !== 'terminal'
        )
          return;
        // Focusing can dismiss Files and move the grid under the pointer. Don't
        // forward the initial click to a terminal application at stale coordinates.
        event.preventDefault();
        activate(id);
      },
      true
    );
    return header;
  }
  for (const button of buttons)
    button.onclick = () => {
      if (controls.hidden || button.disabled) return;
      const size = Number(button.dataset.layout);
      if (count === size) return;
      count = size;
      slots = sshIds().slice(0, count);
      activate(state.current);
    };
  narrow.addEventListener('change', render);
  window.addEventListener(
    'keydown',
    event => {
      if (
        shown.length < 2 ||
        state.view !== 'terminal' ||
        document.querySelector('dialog[open]') ||
        !event.altKey ||
        !event.shiftKey ||
        event.ctrlKey ||
        event.metaKey ||
        !/^Digit[1-4]$/.test(event.code)
      )
        return;
      const id = shown[Number(event.code.slice(-1)) - 1];
      if (!id) return;
      event.preventDefault();
      event.stopImmediatePropagation();
      activate(id);
    },
    true
  );
  return {
    attach,
    render,
    fit,
    dragSource,
    detach: tab => observer.unobserve(tab.container),
    next: () => shown.find(id => state.tabs.has(id)) ?? state.tabs.keys().next().value
  };
}
