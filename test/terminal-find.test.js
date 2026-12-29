'use strict';
const { test } = require('node:test'),
  assert = require('node:assert/strict');
function buffer(rows) {
  return {
    length: rows.length,
    getLine(i) {
      const row = rows[i];
      if (!row) return;
      return {
        isWrapped: !!row.wrapped,
        translateToString: () => row.cells.join(''),
        getCell(col) {
          const char = row.cells[col];
          return {
            getChars: () => char || '',
            getWidth: () => (char === null ? 0 : char === '界' || char === '🙂' ? 2 : 1)
          };
        }
      };
    }
  };
}
test('terminal search respects cell positions, wrapped lines and Unicode', async () => {
  const { terminalMatches } = await import('../public/assets/workspace/terminal-find.mjs');
  const b = buffer([
    { cells: ['a', 'b', '界', null, 'x'] },
    { wrapped: true, cells: ['y', '🙂', null, 'e\u0301', 'z'] },
    { cells: ['a', 'b', 'c', 'd', 'e'] }
  ]);
  assert.deepEqual([...terminalMatches(b, 5, 'xy🙂')], [{ position: 4, col: 4, row: 0, length: 4 }]);
  assert.deepEqual([...terminalMatches(b, 5, '🙂e\u0301')], [{ position: 6, col: 1, row: 1, length: 3 }]);
  assert.deepEqual(
    [...terminalMatches(b, 5, 'ab')],
    [
      { position: 0, col: 0, row: 0, length: 2 },
      { position: 10, col: 0, row: 2, length: 2 }
    ]
  );
  assert.deepEqual([...terminalMatches(b, 5, 'za')], []);
  assert.deepEqual([...terminalMatches(b, 5, '')], []);
});
