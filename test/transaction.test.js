'use strict';
const test = require('node:test'),
  assert = require('node:assert/strict');
const { DatabaseSync } = require('node:sqlite');
const { transaction } = require('../src/core/storage');

function fixture() {
  const db = new DatabaseSync(':memory:');
  db.exec('CREATE TABLE items(name TEXT NOT NULL)');
  const add = name => db.prepare('INSERT INTO items(name) VALUES(?)').run(name);
  const names = () =>
    db
      .prepare('SELECT name FROM items ORDER BY rowid')
      .all()
      .map(r => r.name);
  return { db, add, names };
}

test('nested transactions commit together with the outer transaction', () => {
  const { db, add, names } = fixture();
  const value = transaction(db, () => {
    add('outer');
    return transaction(db, () => {
      add('inner');
      return 'done';
    });
  });
  assert.equal(value, 'done');
  assert.deepEqual(names(), ['outer', 'inner']);
});

test('a caught nested failure rolls back only the nested writes', () => {
  const { db, add, names } = fixture();
  transaction(db, () => {
    add('outer');
    assert.throws(
      () =>
        transaction(db, () => {
          add('inner');
          throw Error('inner failure');
        }),
      /inner failure/
    );
    add('after');
  });
  assert.deepEqual(names(), ['outer', 'after']);
});

test('an outer failure discards committed nested work', () => {
  const { db, add, names } = fixture();
  assert.throws(
    () =>
      transaction(db, () => {
        transaction(db, () => add('inner'));
        throw Error('outer failure');
      }),
    /outer failure/
  );
  assert.deepEqual(names(), []);
  transaction(db, () => add('next'));
  assert.deepEqual(names(), ['next']);
});

test('asynchronous work is rejected and rolled back', () => {
  const { db, add, names } = fixture();
  assert.throws(
    () =>
      transaction(db, async () => {
        add('sync part');
      }),
    /must be synchronous/
  );
  assert.deepEqual(names(), []);
});

test('automatic SQLite rollback inside nested work keeps the original error', () => {
  const { db, add, names } = fixture();
  db.exec(
    "CREATE TEMP TRIGGER fixture_auto_rollback BEFORE INSERT ON items WHEN NEW.name='abort' BEGIN SELECT RAISE(ROLLBACK,'fixture automatic rollback'); END"
  );
  assert.throws(
    () =>
      transaction(db, () => {
        add('outer');
        transaction(db, () => add('abort'));
      }),
    /fixture automatic rollback/
  );
  assert.deepEqual(names(), []);
  transaction(db, () => add('recovered'));
  assert.deepEqual(names(), ['recovered']);
});
