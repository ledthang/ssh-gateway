'use strict';
const test = require('node:test'),
  assert = require('node:assert/strict');
test('file model keeps context, path validation and sorting independent of DOM', async () => {
  const { remoteJoin, sameContext, validName, visibleEntries, MAX_SELECTION, MAX_TRANSFER_BYTES } =
    await import('../public/assets/workspace/file-model.mjs');
  assert.equal(remoteJoin('/', '..'), '/');
  assert.equal(remoteJoin('.', '..'), '..');
  assert.equal(remoteJoin('..', '..'), '../..');
  assert.equal(remoteJoin('/srv/data', '..'), '/srv');
  assert.equal(remoteJoin('/srv', 'file.txt'), '/srv/file.txt');
  for (const invalid of ['', '.', '..', 'a/b', 'a\n', 'a\r', 'a\0']) assert.equal(validName(invalid), false);
  assert.equal(validName('a b.txt'), true);
  const context = { session: 'fixture', dir: '.', generation: 1 };
  assert.equal(sameContext(context, { ...context }), true);
  for (const changed of [{ generation: 2 }, { dir: '/tmp' }, { session: 'other' }])
    assert.equal(sameContext(context, { ...context, ...changed }), false);
  assert.equal(sameContext(null, context), false);
  const entries = [
    { name: 'b.txt', is_dir: false, size: 2, mtime: 4 },
    { name: 'a.txt', is_dir: false, size: 9, mtime: 1 },
    { name: 'z', is_dir: true, size: 0, mtime: 0 }
  ];
  const names = (filter, sort) => visibleEntries(entries, filter, sort).map(e => e.name);
  assert.deepEqual(names('', 'name'), ['z', 'a.txt', 'b.txt']);
  assert.deepEqual(names('', 'name-desc'), ['z', 'b.txt', 'a.txt']);
  assert.deepEqual(names('', 'size'), ['z', 'a.txt', 'b.txt']);
  assert.deepEqual(names('', 'modified'), ['z', 'b.txt', 'a.txt']);
  assert.deepEqual(names('A.TXT', 'name'), ['a.txt']);
  assert.deepEqual(
    entries.map(e => e.name),
    ['b.txt', 'a.txt', 'z']
  );
  assert.equal(MAX_SELECTION, 20);
  assert.equal(MAX_TRANSFER_BYTES, 2 ** 40);
});

test('dot entries are hidden before filtering and sorting unless explicitly shown', async () => {
  const { visibleEntries } = await import('../public/assets/workspace/file-model.mjs');
  const entries = [
    { name: '.private.txt', is_dir: false },
    { name: 'notes.txt', is_dir: false },
    { name: '.config', is_dir: true }
  ];
  assert.deepEqual(
    visibleEntries(entries, '', 'name').map(e => e.name),
    ['notes.txt']
  );
  assert.deepEqual(visibleEntries(entries, 'private', 'name'), []);
  assert.deepEqual(
    visibleEntries(entries, 'private', 'name', true).map(e => e.name),
    ['.private.txt']
  );
  assert.deepEqual(
    visibleEntries(entries, '', 'name', true).map(e => e.name),
    ['.config', '.private.txt', 'notes.txt']
  );
});

test('OSC 7 accepts only bounded local file paths and decodes once', async () => {
  const { terminalDirectory: parse } = await import('../public/assets/workspace/file-model.mjs');
  const host = 'example.com';
  assert.equal(parse('file://EXAMPLE.com/a%20b/%E2%98%83%23%2520', host), '/a b/☃#%20');
  assert.equal(parse('file:///', host), '/');
  for (const uri of [
    'https://example.com/a',
    'file://other.example.com/a',
    'file://user@example.com/a',
    'file:////other/a',
    'file:///%2e%2e/a',
    'file:///a%2Fb',
    'file:///%00',
    'file:///%0a',
    'file:///a#b',
    'file:///a?b',
    'file:///%ZZ',
    'file:///%ff',
    'file:///' + 'a'.repeat(2048)
  ])
    assert.equal(parse(uri, host), null);
});

test('directory reports are scoped to one terminal attempt', async () => {
  const { trackDirectory } = await import('../public/assets/workspace/file-model.mjs');
  function fixture() {
    const terminal = {
      write: (_, done) => done(),
      parser: {
        registerOscHandler(id, handler) {
          assert.equal(id, 7);
          terminal.report = handler;
          return { dispose() {} };
        }
      }
    };
    return { terminal, address: 'example.com' };
  }
  const a = fixture(),
    b = fixture();
  let live = true;
  trackDirectory(a, () => live);
  trackDirectory(b, () => true);
  const old = a.terminal.report;
  old('file:///one');
  old('file:///two');
  b.terminal.report('file:///other');
  assert.equal(a.cwd, '/two');
  assert.equal(b.cwd, '/other');
  live = false;
  trackDirectory(a, () => true);
  old('file:///stale');
  assert.equal(a.cwd, null);
  a.terminal.report('file:///new');
  assert.equal(a.cwd, '/new');
});
