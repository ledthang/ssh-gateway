'use strict';
const test = require('node:test'),
  assert = require('node:assert/strict');
const fs = require('node:fs'),
  os = require('node:os'),
  path = require('node:path'),
  crypto = require('node:crypto');
const vault = require('../src/ssh/key-vault');
test('legacy keys migrate, ciphertext is bound to identity, wrong/missing key fails closed', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'gateway-vault-'));
  try {
    const root = path.join(dir, 'keys');
    fs.mkdirSync(root, { mode: 0o700 });
    const ids = [crypto.randomUUID(), crypto.randomUUID()],
      files = ids.map(id => {
        const folder = path.join(root, id);
        fs.mkdirSync(folder, { mode: 0o700 });
        return path.join(folder, 'id_ed25519');
      });
    const fixture = Buffer.from('-----BEGIN OPENSSH PRIVATE KEY-----\nsynthetic test bytes\n');
    fs.writeFileSync(files[0], fixture, { mode: 0o600 });
    vault.initialize(dir);
    assert.deepEqual(vault.load(dir, files[0]), fixture);
    assert.equal(fs.readFileSync(files[0]).includes(fixture), false);
    vault.initialize(dir);
    assert.deepEqual(vault.load(dir, files[0]), fixture);
    fs.copyFileSync(files[0], files[1]);
    assert.throws(() => vault.load(dir, files[1]));
    assert.throws(() => vault.initialize(dir));
    fs.unlinkSync(files[1]);
    const runtime = vault.materialize(dir, files[0]);
    assert.ok(runtime.file.startsWith('/dev/shm/'));
    assert.deepEqual(fs.readFileSync(runtime.file), fixture);
    runtime.cleanup();
    assert.equal(fs.existsSync(runtime.file), false);
    const master = path.join(dir, 'ssh-storage.key');
    fs.unlinkSync(master);
    assert.throws(() => vault.initialize(dir), /Missing SSH storage key/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('external key can replace local copy without re-encryption; wrong key and permissions fail', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'gateway-external-vault-')),
    secrets = fs.mkdtempSync(path.join(os.tmpdir(), 'gateway-external-secret-'));
  const old = process.env.SSH_STORAGE_KEY_FILE;
  delete process.env.SSH_STORAGE_KEY_FILE;
  try {
    fs.mkdirSync(path.join(dir, 'keys'), { mode: 0o700 });
    vault.initialize(dir);
    const fixture = crypto.randomBytes(20),
      encrypted = vault.protect(dir, 'mfa:1', fixture);
    const local = path.join(dir, 'ssh-storage.key'),
      external = path.join(secrets, 'master');
    fs.copyFileSync(local, external);
    fs.chmodSync(external, 0o600);
    fs.unlinkSync(local);
    process.env.SSH_STORAGE_KEY_FILE = external;
    vault.initialize(dir);
    assert.deepEqual(vault.reveal(dir, 'mfa:1', encrypted), fixture);
    fs.chmodSync(external, 0o644);
    assert.throws(() => vault.initialize(dir), /permissions/);
    fs.chmodSync(external, 0o600);
    fs.writeFileSync(external, crypto.randomBytes(32));
    assert.throws(() => vault.initialize(dir), /does not match/);
    delete process.env.SSH_STORAGE_KEY_FILE;
    assert.throws(() => vault.initialize(dir), /Missing SSH storage key/);
  } finally {
    if (old === undefined) delete process.env.SSH_STORAGE_KEY_FILE;
    else process.env.SSH_STORAGE_KEY_FILE = old;
    fs.rmSync(dir, { recursive: true, force: true });
    fs.rmSync(secrets, { recursive: true, force: true });
  }
});

test('mounted key reads and OpenSSH snapshots enforce directory, file type, permissions and size', () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'gateway-mount-fixture-')),
    dir = path.join(root, 'data'),
    mount = path.join(root, 'mounted');
  const prior = process.env.SSH_MOUNTED_KEYS_DIR;
  process.env.SSH_MOUNTED_KEYS_DIR = mount;
  try {
    fs.mkdirSync(dir);
    fs.mkdirSync(mount);
    const key = path.join(mount, 'fixture'),
      outside = path.join(root, 'outside');
    fs.writeFileSync(key, 'synthetic fixture', { mode: 0o600 });
    fs.writeFileSync(outside, 'outside', { mode: 0o600 });
    assert.equal(vault.load(dir, key).toString(), 'synthetic fixture');
    const tmp = vault.materialize(dir, key);
    try {
      fs.writeFileSync(key, 'replacement');
      assert.equal(fs.readFileSync(tmp.file, 'utf8'), 'synthetic fixture');
    } finally {
      tmp.cleanup();
    }
    assert.throws(() => vault.load(dir, outside), /outside/);
    fs.symlinkSync(outside, path.join(mount, 'link'));
    assert.throws(() => vault.load(dir, path.join(mount, 'link')), /symlinks/);
    fs.symlinkSync(root, path.join(mount, 'parent'));
    assert.throws(() => vault.load(dir, path.join(mount, 'parent', 'outside')), /symlinks/);
    fs.chmodSync(key, 0o644);
    assert.throws(() => vault.load(dir, key), /permissions/);
    fs.chmodSync(key, 0o600);
    fs.writeFileSync(key, Buffer.alloc(65537));
    assert.throws(() => vault.load(dir, key), /size/);
    require('node:child_process').execFileSync('mkfifo', [path.join(mount, 'fifo')]);
    assert.throws(() => vault.load(dir, path.join(mount, 'fifo')), /permissions or size/);
  } finally {
    if (prior === undefined) delete process.env.SSH_MOUNTED_KEYS_DIR;
    else process.env.SSH_MOUNTED_KEYS_DIR = prior;
    fs.rmSync(root, { recursive: true, force: true });
  }
});
