'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const fs=require('node:fs'),os=require('node:os'),path=require('node:path');
const {spawnSync}=require('node:child_process');
const {DatabaseSync}=require('node:sqlite');
test('existing enabled grants migrate to temporary and disabled grants remain denied',()=>{
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'ssh-access-migration-'));
 try{
  const db=new DatabaseSync(path.join(dir,'gateway.sqlite'));
  db.exec('CREATE TABLE grants(agent_id INTEGER, identity_id INTEGER,enabled INTEGER,PRIMARY KEY(agent_id,identity_id)); INSERT INTO grants VALUES(1,2,1),(2,2,0);');
  db.close();
  const migrate=()=>{
   const result=spawnSync(process.execPath,['-e',`const {server,db}=require('./server');server.shutdown().then(()=>db.close());`],{cwd:path.resolve(__dirname,'..'),env:{...process.env,DATA_DIR:dir},timeout:12000});
   assert.equal(result.status,0,'startup should finish the migration');
  };
  migrate();
  migrate();
  const upgraded=new DatabaseSync(path.join(dir,'gateway.sqlite'));
  assert.deepEqual(upgraded.prepare('SELECT mode FROM grants ORDER BY agent_id').all().map(r=>r.mode),['temporary','denied']);
  assert.throws(()=>upgraded.exec("UPDATE grants SET mode='unknown'"),/CHECK constraint failed/);
  upgraded.close();
 }finally{fs.rmSync(dir,{recursive:true,force:true});}
});
