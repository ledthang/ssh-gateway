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
const statements = new WeakMap();
const MAX_CACHED_STATEMENTS = 256;
function statement(db, sql) {
  let cache = statements.get(db);
  if (!cache) statements.set(db, (cache = new Map()));
  let prepared = cache.get(sql);
  if (!prepared) {
    if (cache.size >= MAX_CACHED_STATEMENTS) cache.delete(cache.keys().next().value);
    cache.set(sql, (prepared = db.prepare(sql)));
  }
  return prepared;
}
const depths = new WeakMap();
// Nested calls join the outer transaction through a savepoint, so a caught
// inner failure undoes only its own writes. Work must stay synchronous.
function transaction(db, work) {
  const depth = depths.get(db) ?? 0,
    savepoint = 'nested_' + depth;
  db.exec(depth ? 'SAVEPOINT ' + savepoint : 'BEGIN IMMEDIATE');
  depths.set(db, depth + 1);
  try {
    const value = work();
    if (typeof value?.then === 'function') throw Error('Transaction work must be synchronous');
    db.exec(depth ? 'RELEASE ' + savepoint : 'COMMIT');
    return value;
  } catch (error) {
    if (!depth) rollbackAndThrow(db, error);
    try {
      db.exec('ROLLBACK TO ' + savepoint + '; RELEASE ' + savepoint);
    } catch (rollbackError) {
      if (!/no such savepoint|no transaction is active/i.test(rollbackError.message)) throw rollbackError;
    }
    throw error;
  } finally {
    depths.set(db, depth);
  }
}
module.exports = { transaction, statement };
