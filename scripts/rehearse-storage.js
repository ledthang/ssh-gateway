'use strict';
const fs=require('node:fs'),path=require('node:path'),assert=require('node:assert/strict');
const {spawnSync}=require('node:child_process'),{DatabaseSync}=require('node:sqlite');
const {createHash}=require('node:crypto');
const {openStorage}=require('../src/core/storage');
const {createRetention,LIMITS}=require('../src/core/retention');
const {err}=require('../src/core/validation');
const MiB=1024*1024;
const available=dir=>{const s=fs.statfsSync(dir);return s.bavail*s.bsize;};
const digest=file=>createHash('sha256').update(fs.readFileSync(file)).digest('hex');
function rehearse(volume,archive){
 // Refuse ordinary paths or shared storage, even when invoked manually.
 assert.ok(volume&&archive&&path.isAbsolute(volume)&&path.isAbsolute(archive));
 assert.equal(fs.realpathSync(volume),volume);assert.equal(fs.realpathSync(archive),archive);
 assert.notEqual(fs.statSync(volume).dev,fs.statSync(archive).dev,'archive must be separate');
 assert.notEqual(fs.statSync(volume).dev,fs.statSync(path.dirname(volume)).dev,'volume must be a distinct filesystem');
 assert.deepEqual(fs.readdirSync(volume).filter(name=>name!=='lost+found'),[]);
 assert.deepEqual(fs.readdirSync(archive),[]);
 const stat=fs.statfsSync(volume);
 assert.ok(stat.blocks*stat.bsize<=800*MiB&&available(volume)>512*MiB,'expected bounded disposable fixture');
 const DIR=path.join(volume,'data'),file=path.join(DIR,'gateway.sqlite'),filler=path.join(volume,'fixture-filler');
 const destination=path.join(archive,'audit.jsonl'),backup=path.join(archive,'gateway.sqlite');
 let store=openStorage(DIR),db=store.db;
 try{
  const {exec,transaction}=store;
  const now=Date.now(),old=now-120*86400000;
  transaction(()=>{
   exec("INSERT INTO hosts(id,name,address,port,enabled) VALUES(1,'example-host','example.com',22,1)");
   exec("INSERT INTO identities(id,host_id,username,key_path,enabled) VALUES(1,1,'operator','/fixture/key',1)");
   exec("INSERT INTO agents(id,name,hash) VALUES(1,'fixture-agent','synthetic-hash')");
   exec("INSERT INTO grants(agent_id,identity_id,enabled,mode) VALUES(1,1,1,'temporary')");
   exec("INSERT INTO leases(id,agent_id,identity_id,expires,revoked) VALUES('fixture-lease',1,1,?,0)",now+600000);
   for(let i=0;i<256;i++)exec('INSERT INTO audit(ts,actor,action,target) VALUES(?,?,?,?)',old,'fixture','old',i+':'+ 'x'.repeat(65536));
   exec('INSERT INTO audit(ts,actor,action,target) VALUES(?,?,?,?)',now,'fixture','recent','keep');
  });
  const snapshot=()=>Object.fromEntries(['hosts','identities','agents','grants','leases'].map(table=>[table,db.prepare('SELECT * FROM '+table+' ORDER BY rowid').all()]));
  const expected=snapshot(),rows=db.prepare('SELECT * FROM audit WHERE ts<? ORDER BY ts,id').all(now-90*86400000).map(row=>JSON.stringify(row)).join('\n')+'\n';
  db.exec('PRAGMA wal_checkpoint(TRUNCATE); PRAGMA journal_mode=DELETE;');
  const beforeSize=fs.statSync(file).size;
  const fillerSize=available(volume)-128*MiB;
  assert.ok(fillerSize>0&&fillerSize<700*MiB);
  const allocated=spawnSync('fallocate',['-l',String(fillerSize),filler],{encoding:'utf8'});
  assert.equal(allocated.status,0,allocated.stderr);
  const low=available(volume);
  const retention=createRetention({...store,DIR,err});
  assert.ok(low>64*MiB&&low<LIMITS.reserveBytes);
  assert.ok(retention.status().reasons.includes('disk_reserve'));
  assert.throws(()=>retention.admitWrite(),{status:503});
  // Stop and free only the file created by this fixture.
  db.close();db=null;
  fs.unlinkSync(filler);
  const recovered=available(volume);
  assert.ok(recovered>=LIMITS.reserveBytes+2*beforeSize+32*MiB);
  fs.copyFileSync(file,backup,fs.constants.COPYFILE_EXCL);
  assert.equal(digest(file),digest(backup),'offline backup matches source bytes');
  const run=spawnSync(process.execPath,[path.resolve(__dirname,'../bin/audit-retention.js'),'--days','90','--apply','--export',destination],{env:{...process.env,DATA_DIR:DIR},encoding:'utf8'});
  assert.equal(run.status,0,run.stderr);assert.equal(JSON.parse(run.stdout).exported,256);
  assert.equal(fs.readFileSync(destination,'utf8'),rows);
  const pruned=available(volume);
  assert.equal(fs.statSync(file).size,beforeSize,'logical prune does not release database file space');
  db=new DatabaseSync(file);
  assert.equal(db.prepare('PRAGMA integrity_check').get().integrity_check,'ok');
  assert.ok(db.prepare('PRAGMA freelist_count').get().freelist_count>0);
  db.exec('VACUUM');
  assert.equal(db.prepare('PRAGMA integrity_check').get().integrity_check,'ok');
  assert.deepEqual(db.prepare('PRAGMA foreign_key_check').all(),[]);
  assert.deepEqual(snapshot(),expected);
  assert.deepEqual(db.prepare('SELECT action FROM audit ORDER BY id').all().map(row=>row.action),['recent','audit.retention']);
  db.close();db=null;
  const compacted=available(volume);
  assert.ok(compacted>pruned+8*MiB,'compaction must reclaim measured filesystem blocks');
  // Reopen matching schema and check the production admission gate.
  store=openStorage(DIR);db=store.db;
  const health=createRetention({...store,DIR,err});
  assert.equal(health.status().admission_blocked,false);
  assert.doesNotThrow(()=>health.admit());
  assert.deepEqual(snapshot(),expected);
  console.log(JSON.stringify({low_bytes:low,after_free_bytes:recovered,after_prune_bytes:pruned,after_compaction_bytes:compacted,reserve_bytes:LIMITS.reserveBytes,archived:256,backup_verified:true,integrity_verified:true,admission:'healthy'}));
 }finally{db?.close();}
}
if(require.main===module){if(process.argv.length!==4)throw Error('Use the disposable rehearsal wrapper');rehearse(process.argv[2],process.argv[3]);}
