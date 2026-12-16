'use strict';
const test = require('node:test'),
  assert = require('node:assert/strict');
const fs = require('node:fs'),
  path = require('node:path');

const DIR = path.join(__dirname, '..', 'public', 'assets', 'workspace');
function imports() {
  const graph = new Map();
  for (const file of fs.readdirSync(DIR).filter(name => name.endsWith('.mjs'))) {
    const source = fs.readFileSync(path.join(DIR, file), 'utf8');
    graph.set(
      file,
      [...source.matchAll(/(?:from|import) '\.\/([\w-]+\.mjs)'/g)].map(match => match[1])
    );
  }
  return graph;
}
function cycles(graph) {
  let index = 0;
  const stack = [],
    seen = new Map(),
    low = new Map(),
    found = [];
  function visit(v) {
    seen.set(v, index);
    low.set(v, index++);
    stack.push(v);
    for (const w of graph.get(v) || []) {
      if (!seen.has(w)) {
        visit(w);
        low.set(v, Math.min(low.get(v), low.get(w)));
      } else if (stack.includes(w)) low.set(v, Math.min(low.get(v), seen.get(w)));
    }
    if (low.get(v) === seen.get(v)) {
      const component = stack.splice(stack.indexOf(v));
      if (component.length > 1) found.push(component.sort());
    }
  }
  for (const v of graph.keys()) if (!seen.has(v)) visit(v);
  return found;
}

test('only the entry point imports the workspace shell', () => {
  for (const [file, targets] of imports())
    if (file !== 'main.mjs') assert.ok(!targets.includes('shell.mjs'), file + ' imports shell.mjs');
});

test('workspace import cycles do not grow beyond the known tab cluster', () => {
  const known = ['explorer.mjs', 'recovery.mjs', 'serial.mjs', 'terminal.mjs'];
  for (const component of cycles(imports()))
    assert.ok(
      component.every(file => known.includes(file)),
      'new import cycle: ' + component.join(' -> ')
    );
});

test('latest request guard rejects superseded and invalidated work', async () => {
  const { createLatest } = await import('../public/assets/shared/latest.mjs');
  const latest = createLatest();
  const first = latest.begin();
  assert.equal(first(), true);
  const observed = latest.capture();
  assert.equal(observed(), true, 'capture does not supersede the running request');
  const second = latest.begin();
  assert.equal(first(), false);
  assert.equal(observed(), false);
  assert.equal(second(), true);
  const before = latest.generation;
  latest.invalidate();
  assert.equal(second(), false);
  assert.notEqual(latest.generation, before, 'contexts from before invalidation stay distinct');
});
