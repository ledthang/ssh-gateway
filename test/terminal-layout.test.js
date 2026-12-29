'use strict';
const test = require('node:test'),
  assert = require('node:assert/strict');
const layout = import('../public/assets/workspace/terminal-layout.mjs');

test('focus keeps pane positions, switching to an off-grid tab replaces only the active slot', async () => {
  const { arrange } = await layout,
    ids = ['a', 'b', 'c', 'd', 'e'];
  assert.deepEqual(arrange(ids, ['b', 'a'], 'a', 'b', 2), ['b', 'a']);
  assert.deepEqual(arrange(ids, ['b', 'a'], 'c', 'a', 2), ['b', 'c']);
  assert.deepEqual(arrange(ids, ['c', 'a', 'b', 'd'], 'e', 'b', 4), ['c', 'a', 'e', 'd']);
  assert.deepEqual(arrange(ids, ['a', 'b'], 'e', 'b', 1), ['e']);
});
test('closing or revoking a session removes stale slots and keeps surviving panes unique', async () => {
  const { arrange } = await layout;
  assert.deepEqual(arrange(['b', 'c', 'd'], ['a', 'b', 'c', 'd'], 'c', 'c', 4), ['b', 'c', 'd']);
  assert.deepEqual(arrange(['b', 'c', 'd'], ['a', 'b'], 'b', 'a', 2), ['b', 'c']);
  assert.deepEqual(arrange([], ['a'], null, 'a', 1), []);
});
