'use strict';
// Offline maintenance. No HTTP endpoint, no automatic deletion, no overwrite.
const fs = require('node:fs'),
  path = require('node:path');
const { DatabaseSync } = require('node:sqlite');
const { parseArgs } = require('node:util');
const { assertSupported } = require('../src/core/schema');
function run(argv = process.argv.slice(2)) {
  const { values } = parseArgs({
    args: argv,
    options: {
      days: { type: 'string' },
      'emergency-hours': { type: 'string' },
      export: { type: 'string' },
      apply: { type: 'boolean', default: false }
    },
    strict: true
  });
  const emergency = values['emergency-hours'] !== undefined,
    days = Number(values.days ?? 90),
    hours = Number(values['emergency-hours']);
  if (emergency && (values.days !== undefined || !Number.isInteger(hours) || hours < 1 || hours > 720))
    throw Error('Emergency retention must preserve 1–720 hours and cannot be combined with --days');
  if (!emergency && (!Number.isInteger(days) || days < 30 || days > 36500))
    throw Error('Retention must be between 30 and 36500 days');
  if (values.apply !== !!values.export)
    throw Error('Apply requires a new export destination; dry-run takes no export path');
  if (values.export && !path.isAbsolute(values.export)) throw Error('Use an absolute export path');
  const file = path.resolve(process.env.DATA_DIR || './data', 'gateway.sqlite');
  if (!fs.existsSync(file) || !fs.lstatSync(file).isFile() || fs.lstatSync(file).isSymbolicLink())
    throw Error('Existing regular gateway database required');
  const db = new DatabaseSync(file, { readOnly: !values.apply }),
    cutoff = Date.now() - (emergency ? hours * 3600000 : days * 86400000);
  try {
    assertSupported(db);
    if (!values.apply) {
      const { n } = db.prepare('SELECT COUNT(*) n FROM audit WHERE ts<?').get(cutoff);
      console.log(JSON.stringify({ dry_run: true, eligible: n, cutoff }));
      return;
    }
    db.exec('BEGIN IMMEDIATE');
    let fd,
      created = false,
      durable = false;
    try {
      fd = fs.openSync(values.export, 'wx', 0o600);
      created = true;
      let exported = 0;
      // Node 22.13 can finalize a temporary StatementSync during iteration.
      // Read bounded pages under the same write transaction instead.
      const firstPage = db.prepare('SELECT id,ts,actor,action,target FROM audit WHERE ts<? ORDER BY ts,id LIMIT 64');
      const nextPage = db.prepare(
        'SELECT id,ts,actor,action,target FROM audit WHERE ts<? AND (ts,id)>(?,?) ORDER BY ts,id LIMIT 64'
      );
      let rows = firstPage.all(cutoff);
      while (rows.length) {
        for (const row of rows) {
          fs.writeFileSync(fd, JSON.stringify(row) + '\n');
          exported++;
        }
        const last = rows.at(-1);
        rows = nextPage.all(cutoff, last.ts, last.id);
      }
      fs.fsyncSync(fd);
      fs.closeSync(fd);
      fd = undefined;
      const parent = fs.openSync(path.dirname(values.export), 'r');
      try {
        fs.fsyncSync(parent);
      } finally {
        fs.closeSync(parent);
      }
      durable = true;
      const result = db.prepare('DELETE FROM audit WHERE ts<?').run(cutoff);
      if (result.changes !== exported) throw Error('Export/delete row count mismatch');
      db.prepare('INSERT INTO audit(ts,actor,action,target) VALUES(?,?,?,?)').run(
        Date.now(),
        'local-operator',
        emergency ? 'audit.retention.emergency' : 'audit.retention',
        JSON.stringify({ exported, cutoff })
      );
      db.exec('COMMIT');
      console.log(JSON.stringify({ dry_run: false, exported, cutoff }));
    } catch (e) {
      // SQLite may already have rolled back (e.g. RAISE(ROLLBACK) or SQLITE_FULL).
      // Finish each cleanup independently; never replace the original failure.
      try {
        db.exec('ROLLBACK');
      } catch (error) {
        if (!/no transaction is active/i.test(error.message))
          console.error('Offline audit transaction rollback failed');
      }
      if (fd !== undefined)
        try {
          fs.closeSync(fd);
        } catch {
          console.error('Offline audit archive close failed');
        }
      if (created && !durable)
        try {
          fs.rmSync(values.export, { force: true });
        } catch {
          console.error('Incomplete audit archive cleanup failed; inspect the export destination');
        }
      throw e;
    }
  } finally {
    db.close();
  }
}
if (require.main === module) run();
module.exports = { run };
