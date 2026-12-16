'use strict';
const test = require('node:test'),
  assert = require('node:assert/strict');
const fs = require('node:fs'),
  os = require('node:os'),
  path = require('node:path');
const { DatabaseSync } = require('node:sqlite');
const { installRetirements } = require('../src/ssh/key-retirements');

test('retirement receipt survives rollback, cleanup failure, restart and owner transfer', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'retirement-fixture-'));
  const dbPath = path.join(dir, 'fixture.sqlite'),
    file = path.join(dir, 'fixture-key');
  let db,
    owner = 1,
    failRemoval = true;
  const actor = { id: 1 },
    successor = { id: 2 },
    outsider = { id: 3 };
  const target = { id: 1, host_id: 1, username: 'operator', address: 'example.com', port: 22 };
  const pub = 'ssh-ed25519 ' + Buffer.from('synthetic-public-key-material').toString('base64') + ' fixture';
  const key = 'fixture-key';
  function open() {
    db = new DatabaseSync(dbPath);
    const one = (s, ...args) => db.prepare(s).get(...args),
      many = (s, ...args) => db.prepare(s).all(...args),
      exec = (s, ...args) => db.prepare(s).run(...args);
    const transaction = fn => {
      db.exec('BEGIN IMMEDIATE');
      try {
        const result = fn();
        db.exec('COMMIT');
        return result;
      } catch (e) {
        db.exec('ROLLBACK');
        throw e;
      }
    };
    db.exec(
      'CREATE TABLE IF NOT EXISTS hosts(id INTEGER PRIMARY KEY); CREATE TABLE IF NOT EXISTS identities(id INTEGER PRIMARY KEY); CREATE TABLE IF NOT EXISTS managed_ssh(active_key TEXT,pending_key TEXT,status TEXT); CREATE TABLE IF NOT EXISTS audit(actor TEXT,action TEXT,target TEXT)'
    );
    db.exec('INSERT OR IGNORE INTO hosts VALUES(1),(2); INSERT OR IGNORE INTO identities VALUES(1)');
    return {
      transaction,
      service: installRetirements({
        db,
        one,
        many,
        exec,
        transaction,
        audit: (...args) => exec('INSERT INTO audit VALUES(?,?,?)', ...args),
        webAuth: { ownsHost: (a, h) => a.id === owner && (h === 1 || h === 2) },
        privatePath: () => file,
        removeRetiredPrivate: p => {
          if (failRemoval) throw Error('synthetic filesystem fault');
          fs.rmSync(p, { force: true });
        }
      })
    };
  }
  try {
    fs.writeFileSync(file, 'synthetic file');
    let { transaction, service } = open();
    assert.throws(
      () =>
        transaction(() => {
          service.record(target, key, pub, 'revoked', actor);
          throw Error('fixture rollback');
        }),
      /fixture rollback/
    );
    assert.equal(service.list(actor, 1).length, 0);
    assert.ok(fs.existsSync(file));
    transaction(() => {
      service.record(target, key, pub, 'revoked', actor);
      db.prepare("INSERT INTO managed_ssh VALUES(?,NULL,'revoked')").run(key);
    });
    assert.equal(service.cleanup(key), false);
    assert.ok(fs.existsSync(file));
    assert.equal(service.list(actor, 1)[0].local_removed_at, null);
    db.close();
    db = null;
    ({ transaction, service } = open());
    const [receipt] = service.list(actor, 1);
    assert.equal(receipt.public_key, pub);
    assert.equal(receipt.address, 'example.com');
    assert.match(receipt.fingerprint, /^SHA256:/);
    const data = { host_id: 1, id: key };
    assert.throws(() => service.list(outsider, 1), { status: 403 });
    assert.throws(() => service.handle('ack-retirement', { ...data, confirm: true }, outsider), { status: 403 });
    assert.throws(() => service.handle('ack-retirement', { ...data, host_id: 2, confirm: true }, actor), {
      status: 404
    });
    assert.throws(() => service.handle('ack-retirement', data, actor), { status: 400 });
    owner = 2;
    assert.throws(() => service.list(actor, 1), { status: 403 });
    service.handle('ack-retirement', { ...data, confirm: true }, successor);
    assert.ok(service.list(successor, 1)[0].remote_confirmed_at);
    assert.equal(service.list(successor, 1)[0].local_removed_at, null);
    failRemoval = false;
    db.prepare("UPDATE managed_ssh SET status='active'").run();
    assert.equal(service.handle('retry-retirement', data, successor).ok, false);
    assert.ok(fs.existsSync(file));
    db.prepare("UPDATE managed_ssh SET status='revoked'").run();
    assert.equal(service.handle('retry-retirement', data, successor).ok, true);
    assert.equal(fs.existsSync(file), false);
    assert.equal(service.list(successor, 1).length, 0);
    assert.equal(db.prepare('SELECT COUNT(*) n FROM audit').get().n, 2);
  } finally {
    if (db) db.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
