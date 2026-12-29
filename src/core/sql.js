'use strict';
// Application code only receives guarded handles. Every statement passes one
// gate, so work inside a transaction cannot silently continue in autocommit.
const raws = new WeakMap(),
  guards = new WeakMap(),
  contexts = new WeakMap(),
  pending = new WeakMap(),
  statements = new WeakMap();
const MAX_CACHED_STATEMENTS = 256;
const GUARDED_STATEMENT_METHODS = new Set(['run', 'get', 'all']);
const SYNC_ONLY = 'Transaction work must be synchronous';
const rawOf = db => raws.get(db) ?? db;

// SQLite can automatically roll back on SQLITE_FULL or other serious errors.
// Do not replace the original storage failure with "no transaction is active".
function rollbackAndThrow(db, error) {
  if (db.isTransaction !== false) {
    try {
      db.exec('ROLLBACK');
    } catch (rollbackError) {
      if (!/no transaction is active/i.test(rollbackError.message)) throw rollbackError;
    }
  }
  throw error;
}
// A failed statement may have made SQLite discard the transaction. BEGIN only
// succeeds when none remains; any outcome but "still inside" fails closed.
function detectLostTransaction(db, context, error) {
  try {
    db.exec('BEGIN');
    db.exec('ROLLBACK');
  } catch (probe) {
    if (/within a transaction/i.test(probe.message)) return;
  }
  context.aborted ??= error;
}
function checked(db, run) {
  if (pending.get(db)) throw Error('Database is blocked until abandoned asynchronous transaction work settles');
  const context = contexts.get(db);
  if (context?.aborted) throw context.aborted;
  try {
    return run();
  } catch (error) {
    if (context) detectLostTransaction(db, context, error);
    throw error;
  }
}
// Each step of an iterator executes SQL, so each step passes the gate.
function guardIterator(db, iterator) {
  return {
    next: () => checked(db, () => iterator.next()),
    return: value => iterator.return?.(value) ?? { done: true, value },
    [Symbol.iterator]() {
      return this;
    }
  };
}
function guardStatement(db, prepared) {
  const methods = new Map();
  return new Proxy(prepared, {
    get(target, key) {
      const value = Reflect.get(target, key);
      if (typeof value !== 'function') return value;
      if (!methods.has(key))
        methods.set(
          key,
          key === 'iterate'
            ? (...args) =>
                guardIterator(
                  db,
                  checked(db, () => value.apply(target, args))
                )
            : GUARDED_STATEMENT_METHODS.has(key)
              ? (...args) => checked(db, () => value.apply(target, args))
              : value.bind(target)
        );
      return methods.get(key);
    }
  });
}
function guard(db) {
  if (raws.has(db)) return db;
  if (guards.has(db)) return guards.get(db);
  const overrides = {
    prepare: sql =>
      guardStatement(
        db,
        checked(db, () => db.prepare(sql))
      ),
    exec: sql => checked(db, () => db.exec(sql))
  };
  const guarded = new Proxy(db, {
    get(target, key) {
      if (Object.hasOwn(overrides, key)) return overrides[key];
      const value = Reflect.get(target, key);
      return typeof value === 'function' ? value.bind(target) : value;
    }
  });
  raws.set(guarded, db);
  guards.set(db, guarded);
  return guarded;
}
function statement(db, sql) {
  db = rawOf(db);
  let cache = statements.get(db);
  if (!cache) statements.set(db, (cache = new Map()));
  let prepared = cache.get(sql);
  if (!prepared) {
    if (cache.size >= MAX_CACHED_STATEMENTS) cache.delete(cache.keys().next().value);
    cache.set(sql, (prepared = guard(db).prepare(sql)));
  }
  return prepared;
}
// Code after an await would run outside the transaction. Refuse every
// statement on this database until the abandoned promise settles.
function holdUntilSettled(db, promise) {
  pending.set(db, (pending.get(db) ?? 0) + 1);
  const release = () => pending.set(db, pending.get(db) - 1);
  promise.then(release, release);
}
function runSync(db, work) {
  const value = work();
  if (typeof value?.then === 'function') {
    holdUntilSettled(db, value);
    throw TypeError(SYNC_ONLY);
  }
  return value;
}
// Nested calls join the outer transaction through a savepoint, so a caught
// inner failure undoes only its own writes. Work must be a synchronous
// function; async functions are refused before they run.
function transaction(db, work) {
  if (Object.prototype.toString.call(work) !== '[object Function]') throw TypeError(SYNC_ONLY);
  db = rawOf(db);
  const context = contexts.get(db);
  return context ? nested(db, context, work) : outermost(db, work);
}
function outermost(db, work) {
  checked(db, () => db.exec('BEGIN IMMEDIATE'));
  const context = { depth: 1, aborted: null };
  contexts.set(db, context);
  try {
    const value = runSync(db, work);
    if (context.aborted) throw context.aborted;
    db.exec('COMMIT');
    return value;
  } catch (error) {
    rollbackAndThrow(db, context.aborted ?? error);
  } finally {
    contexts.delete(db);
  }
}
function nested(db, context, work) {
  if (context.aborted) throw context.aborted;
  const savepoint = 'nested_' + context.depth++;
  try {
    db.exec('SAVEPOINT ' + savepoint);
    const value = runSync(db, work);
    if (context.aborted) throw context.aborted;
    db.exec('RELEASE ' + savepoint);
    return value;
  } catch (error) {
    if (!context.aborted)
      try {
        db.exec('ROLLBACK TO ' + savepoint + '; RELEASE ' + savepoint);
      } catch (rollbackError) {
        if (!/no such savepoint|no transaction is active/i.test(rollbackError.message)) throw rollbackError;
        context.aborted = error;
      }
    throw context.aborted ?? error;
  } finally {
    context.depth--;
  }
}
module.exports = { guard, transaction, statement };
