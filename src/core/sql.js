'use strict';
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
const contexts = new WeakMap();
const statements = new WeakMap();
const MAX_CACHED_STATEMENTS = 256;
function statement(db, sql) {
  const context = contexts.get(db);
  if (context && !context.aborted && db.isTransaction === false)
    abort(db, context, Error('SQLite rolled back the active transaction'));
  if (context?.aborted) throw context.aborted;
  let cache = statements.get(db);
  if (!cache) statements.set(db, (cache = new Map()));
  let prepared = cache.get(sql);
  if (!prepared) {
    if (cache.size >= MAX_CACHED_STATEMENTS) cache.delete(cache.keys().next().value);
    cache.set(sql, (prepared = db.prepare(sql)));
  }
  return prepared;
}
const transactionLost = error => /no such savepoint|no transaction is active/i.test(error.message);
// After SQLite discards the whole transaction, later writes in the same work
// would autocommit. Capture them in a fresh transaction that the outermost
// call always rolls back, and refuse any further helper statements.
function abort(db, context, error) {
  if (context.aborted) return;
  context.aborted = error;
  try {
    db.exec('BEGIN');
  } catch (beginError) {
    if (!/within a transaction/i.test(beginError.message)) throw beginError;
  }
}
function runSync(work) {
  const value = work();
  if (typeof value?.then === 'function') throw TypeError('Transaction work must be synchronous');
  return value;
}
// Nested calls join the outer transaction through a savepoint, so a caught
// inner failure undoes only its own writes. Work must be a synchronous
// function: code after an await would run after commit or rollback.
function transaction(db, work) {
  if (Object.prototype.toString.call(work) !== '[object Function]')
    throw TypeError('Transaction work must be synchronous');
  const context = contexts.get(db);
  return context ? nested(db, context, work) : outermost(db, work);
}
function outermost(db, work) {
  db.exec('BEGIN IMMEDIATE');
  const context = { depth: 1, aborted: null };
  contexts.set(db, context);
  try {
    const value = runSync(work);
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
    const value = runSync(work);
    if (context.aborted) throw context.aborted;
    db.exec('RELEASE ' + savepoint);
    return value;
  } catch (error) {
    if (context.aborted) throw context.aborted;
    try {
      db.exec('ROLLBACK TO ' + savepoint + '; RELEASE ' + savepoint);
    } catch (rollbackError) {
      if (!transactionLost(rollbackError)) throw rollbackError;
      abort(db, context, error);
    }
    throw error;
  } finally {
    context.depth--;
  }
}
module.exports = { transaction, statement };
