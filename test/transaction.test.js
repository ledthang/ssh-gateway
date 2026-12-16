'use strict';
const test = require('node:test'),
  assert = require('node:assert/strict');
const { DatabaseSync } = require('node:sqlite');
const { transaction } = require('../src/core/storage');
const { guard } = require('../src/core/sql');

function fixture() {
  const db = guard(new DatabaseSync(':memory:'));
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

test('cached statements are reused per database, bounded and survive schema changes', () => {
  const { statement } = require('../src/core/storage');
  const { db } = fixture(),
    other = fixture().db;
  const sql = 'SELECT COUNT(*) n FROM items';
  assert.equal(statement(db, sql), statement(db, sql));
  assert.notEqual(statement(db, sql), statement(other, sql));
  const first = statement(db, 'SELECT 0 n');
  for (let i = 1; i <= 256; i++) statement(db, 'SELECT ' + i + ' n');
  assert.notEqual(statement(db, 'SELECT 0 n'), first);
  const select = statement(db, 'SELECT * FROM items');
  db.exec("ALTER TABLE items ADD COLUMN note TEXT NOT NULL DEFAULT 'fixture'");
  statement(db, 'INSERT INTO items(name) VALUES(?)').run('after');
  assert.deepEqual({ ...statement(db, 'SELECT * FROM items').get() }, { name: 'after', note: 'fixture' });
  assert.equal(statement(db, 'SELECT * FROM items'), select);
});

test('writes after a caught automatic rollback never persist', () => {
  const { db, add, names } = fixture();
  db.exec(
    "CREATE TEMP TRIGGER fixture_auto_rollback BEFORE INSERT ON items WHEN NEW.name='abort' BEGIN SELECT RAISE(ROLLBACK,'fixture automatic rollback'); END"
  );
  for (const swallow of [
    () => {},
    () => {
      throw Error('fixture outer failure');
    }
  ])
    assert.throws(
      () =>
        transaction(db, () => {
          add('before');
          try {
            transaction(db, () => add('abort'));
          } catch {
            // Callers must not be able to continue in autocommit mode.
          }
          add('after');
          swallow();
        }),
      /fixture automatic rollback/
    );
  assert.deepEqual(names(), []);
  assert.throws(
    () =>
      transaction(db, () => {
        try {
          transaction(db, () => add('abort'));
        } catch {
          // A later nested transaction must also refuse to start.
        }
        transaction(db, () => add('nested after abort'));
      }),
    /fixture automatic rollback/
  );
  assert.deepEqual(names(), []);
  transaction(db, () => add('recovered'));
  assert.deepEqual(names(), ['recovered']);
});

test('async work is refused before it runs', async () => {
  const { db, add, names } = fixture();
  let started = false;
  assert.throws(
    () =>
      transaction(db, async () => {
        started = true;
        await null;
        add('async continuation');
      }),
    /must be synchronous/
  );
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(started, false);
  assert.deepEqual(names(), []);
});

test('a caught automatic rollback from a raw statement in outer work fails closed', () => {
  const { db, add, names } = fixture();
  db.exec(
    "CREATE TEMP TRIGGER fixture_auto_rollback BEFORE INSERT ON items WHEN NEW.name='abort' BEGIN SELECT RAISE(ROLLBACK,'fixture automatic rollback'); END"
  );
  let refused;
  assert.throws(
    () =>
      transaction(db, () => {
        add('before');
        try {
          db.prepare('INSERT INTO items(name) VALUES(?)').run('abort');
        } catch {
          // Swallowed on purpose: the helper must still refuse to continue.
        }
        try {
          db.exec("INSERT INTO items(name) VALUES('after')");
        } catch (error) {
          refused = error;
        }
      }),
    /fixture automatic rollback/
  );
  assert.match(refused.message, /fixture automatic rollback/);
  assert.deepEqual(names(), []);
});

test('no second automatic rollback can run after a nested abort', () => {
  const { db, add, names } = fixture();
  db.exec(
    "CREATE TEMP TRIGGER fixture_auto_rollback BEFORE INSERT ON items WHEN NEW.name LIKE 'abort%' BEGIN SELECT RAISE(ROLLBACK,'fixture automatic rollback'); END"
  );
  assert.throws(
    () =>
      transaction(db, () => {
        try {
          transaction(db, () => add('abort-1'));
        } catch {
          // First loss detected through the nested savepoint.
        }
        for (const name of ['abort-2', 'after'])
          try {
            add(name);
          } catch {
            // Every later statement is refused, so nothing reaches autocommit.
          }
      }),
    /fixture automatic rollback/
  );
  assert.deepEqual(names(), []);
});

test('a synchronous callback returning a promise cannot write after rollback', async () => {
  const { db, add, names } = fixture();
  let continuation;
  assert.throws(
    () =>
      transaction(db, () => {
        add('inside');
        return (continuation = Promise.resolve().then(() => add('after rollback')));
      }),
    /must be synchronous/
  );
  await assert.rejects(continuation, /blocked until abandoned asynchronous/);
  await new Promise(resolve => setImmediate(resolve));
  assert.deepEqual(names(), []);
  transaction(db, () => add('recovered'));
  assert.deepEqual(names(), ['recovered']);
});

test('iterator steps pass the same guard as other statements', () => {
  const { db, add, names } = fixture();
  db.exec(
    "CREATE TEMP TRIGGER fixture_auto_rollback BEFORE INSERT ON items WHEN NEW.name='abort' BEGIN SELECT RAISE(ROLLBACK,'fixture automatic rollback'); END"
  );
  assert.throws(
    () =>
      transaction(db, () => {
        add('before');
        // The insert only runs when the iterator first advances.
        const rows = db.prepare("INSERT INTO items(name) VALUES('abort') RETURNING name").iterate();
        try {
          rows.next();
        } catch {
          // Swallowed on purpose: the helper must still refuse to continue.
        }
        add('after');
      }),
    /fixture automatic rollback/
  );
  assert.deepEqual(names(), []);
  add('outside');
  assert.deepEqual(
    [...db.prepare('SELECT name FROM items').iterate()].map(r => r.name),
    ['outside']
  );
});
