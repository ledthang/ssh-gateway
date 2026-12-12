'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const fs=require('node:fs'),os=require('node:os'),path=require('node:path'),crypto=require('node:crypto');
const vault=require('../src/ssh/key-vault');
test('legacy keys migrate, ciphertext is bound to identity, wrong/missing key fails closed',()=>{
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'gateway-vault-'));
 try{
  const root=path.join(dir,'keys');fs.mkdirSync(root,{mode:0o700});
  const ids=[crypto.randomUUID(),crypto.randomUUID()],files=ids.map(id=>{const folder=path.join(root,id);fs.mkdirSync(folder,{mode:0o700});return path.join(folder,'id_ed25519');});
  const fixture=Buffer.from('-----BEGIN OPENSSH PRIVATE KEY-----\nsynthetic test bytes\n');
  fs.writeFileSync(files[0],fixture,{mode:0o600});
  vault.initialize(dir);assert.deepEqual(vault.load(dir,files[0]),fixture);
  assert.equal(fs.readFileSync(files[0]).includes(fixture),false);
  vault.initialize(dir);assert.deepEqual(vault.load(dir,files[0]),fixture);
  fs.copyFileSync(files[0],files[1]);assert.throws(()=>vault.load(dir,files[1]));assert.throws(()=>vault.initialize(dir));fs.unlinkSync(files[1]);
  const runtime=vault.materialize(dir,files[0]);assert.ok(runtime.file.startsWith('/dev/shm/'));assert.deepEqual(fs.readFileSync(runtime.file),fixture);runtime.cleanup();assert.equal(fs.existsSync(runtime.file),false);
  const master=path.join(dir,'ssh-storage.key');fs.unlinkSync(master);assert.throws(()=>vault.initialize(dir),/Missing SSH storage key/);
 }finally{fs.rmSync(dir,{recursive:true,force:true});}
});
