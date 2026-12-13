'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),fs=require('node:fs'),os=require('node:os'),path=require('node:path');
const {spawnSync}=require('node:child_process'),{DatabaseSync}=require('node:sqlite');
test('audit retention dry run, exclusive export and transactional prune',()=>{
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'gateway-audit-retention-')),file=path.join(dir,'gateway.sqlite'),dest=path.join(dir,'export.jsonl');
 const db=new DatabaseSync(file);
 try{
  db.exec('CREATE TABLE audit(id INTEGER PRIMARY KEY,ts INTEGER,actor TEXT,action TEXT,target TEXT)');
  const add=db.prepare('INSERT INTO audit(ts,actor,action,target) VALUES(?,?,?,?)');add.run(Date.now()-120*86400000,'fixture','old','example');add.run(Date.now(),'fixture','new','example');
  const run=(...args)=>spawnSync(process.execPath,[path.resolve(__dirname,'../bin/audit-retention.js'),...args],{env:{...process.env,DATA_DIR:dir},encoding:'utf8'});
  const dry=run('--days','90');assert.equal(dry.status,0,dry.stderr);assert.equal(JSON.parse(dry.stdout).eligible,1);assert.equal(db.prepare('SELECT COUNT(*) n FROM audit').get().n,2);
  assert.notEqual(run('--days','1','--apply','--export',dest).status,0);
  fs.writeFileSync(dest,'existing');assert.notEqual(run('--days','90','--apply','--export',dest).status,0);assert.equal(fs.readFileSync(dest,'utf8'),'existing');fs.unlinkSync(dest);
  db.exec("CREATE TRIGGER reject_prune BEFORE DELETE ON audit BEGIN SELECT RAISE(ABORT,'fixture rollback'); END");
  assert.notEqual(run('--days','90','--apply','--export',dest).status,0);assert.equal(db.prepare('SELECT COUNT(*) n FROM audit').get().n,2);assert.ok(fs.existsSync(dest));fs.unlinkSync(dest);
  db.exec('DROP TRIGGER reject_prune');
  const applied=run('--days','90','--apply','--export',dest);assert.equal(applied.status,0,applied.stderr);assert.equal(JSON.parse(applied.stdout).exported,1);
  assert.equal(JSON.parse(fs.readFileSync(dest,'utf8')).action,'old');assert.equal(fs.statSync(dest).mode&0o777,0o600);
  assert.deepEqual(db.prepare('SELECT action FROM audit ORDER BY id').all().map(r=>r.action),['new','audit.retention']);
  add.run(Date.now()-2*3600000,'fixture','older-recent','example');
  assert.notEqual(run('--emergency-hours','0').status,0);assert.notEqual(run('--days','90','--emergency-hours','1').status,0);
  const emergency=path.join(dir,'emergency.jsonl');assert.equal(JSON.parse(run('--emergency-hours','1').stdout).eligible,1);
  const result=run('--emergency-hours','1','--apply','--export',emergency);assert.equal(result.status,0,result.stderr);assert.equal(JSON.parse(fs.readFileSync(emergency,'utf8')).action,'older-recent');
  assert.deepEqual(db.prepare('SELECT action FROM audit ORDER BY id').all().map(r=>r.action),['new','audit.retention','audit.retention.emergency']);
 }finally{db.close();fs.rmSync(dir,{recursive:true,force:true});}
});
