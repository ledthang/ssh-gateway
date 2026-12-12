'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),http=require('node:http'),fs=require('node:fs'),os=require('node:os'),path=require('node:path');
const {createApplication}=require('../src/application'),{loadConfig}=require('../src/config');
const {createSftp}=require('../src/ssh/sftp');
test('revoked key cannot finish a partially received management request; key creation is atomic',async()=>{
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'gateway-race-'));let app;
 try{
  app=createApplication(loadConfig({DATA_DIR:dir}));const {db,server}=app;
  db.prepare("UPDATE web_users SET must_change=0 WHERE username='admin'").run();
  const admin={id:1,role:'admin',kind:'human',source:'session',enabled:1,must_change:0};
  const key=server.auth.api(admin,'/api/keys/create',{name:'fixture-race',scopes:['hosts:manage']});
  db.exec("CREATE TRIGGER reject_fixture_agent BEFORE INSERT ON agents BEGIN SELECT RAISE(ABORT,'fixture rollback'); END");
  const before=db.prepare('SELECT COUNT(*) n FROM web_keys').get().n;
  assert.throws(()=>server.auth.api(admin,'/api/keys/create',{name:'fixture-mcp',scopes:['mcp:call']}),/fixture rollback/);
  assert.equal(db.prepare('SELECT COUNT(*) n FROM web_keys').get().n,before);
  await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
  const response=new Promise((resolve,reject)=>{
   const req=http.request({hostname:'127.0.0.1',port:server.address().port,path:'/api/hosts',method:'POST',headers:{authorization:'Bearer '+key.token,'content-type':'application/json'}},res=>{res.resume();resolve(res.statusCode);});
   req.on('error',reject);req.write('{"name":"fixture-race",');
   setTimeout(()=>{server.auth.api(admin,'/api/keys/revoke',{id:key.id});req.end('"address":"192.0.2.15"}');},50);
  });
  assert.equal(await response,401);assert.equal(db.prepare('SELECT COUNT(*) n FROM hosts').get().n,0);
 }finally{if(app)await app.close();fs.rmSync(dir,{recursive:true,force:true});}
});
test('independent SFTP revalidates permission after async SSH handshake',async()=>{
 let active=true,open=0,closed=0,release;
 const connected=new Promise(resolve=>{release=resolve;});
 const actor={id:1,source:'key'};
 const handler=createSftp({DIR:'/fixture',knownHosts:'/fixture',getTarget:()=>({id:1}),exec:()=>{},sessions:new Map(),authorized:()=>true,webAuth:{stillActive:()=>active,scope:()=>true,canIdentity:()=>true},required:id=>id,safeAudit:()=>{},connect:()=>connected});
 const pending=handler('/api/sftp/mkdir',{identity_id:1,path:'/fixture'},actor);
 active=false;release({conn:{end(){closed++;},sftp(){open++;}},t:{host_id:1}});
 await assert.rejects(pending,/revoked/);assert.equal(open,0);assert.ok(closed>0);
});

test('SFTP directory EOF status ends listing normally',async()=>{
 const actor={id:1,source:'key'};let reads=0;
 const channel={opendir(_p,cb){cb(null,Buffer.from('handle'));},readdir(_h,cb){if(reads++)cb(Object.assign(Error('EOF'),{code:1}));else cb(null,[{filename:'fixture.txt',attrs:{size:1}}]);},close(_h,cb){cb();},end(){}};
 const handler=createSftp({DIR:'/fixture',knownHosts:'/fixture',getTarget:()=>({id:1}),exec:()=>{},sessions:new Map(),authorized:()=>true,webAuth:{stillActive:()=>true,scope:()=>true,canIdentity:()=>true},required:id=>id,safeAudit:()=>{},connect:async()=>({conn:{sftp(cb){cb(null,channel);},end(){}},t:{host_id:1}})});
 const result=await handler('/api/sftp/list',{identity_id:1,path:'/fixture'},actor);
 assert.equal(result.entries.length,1);assert.equal(result.entries[0].name,'fixture.txt');
});

test('bounded download closes handle before connection and rejects growing file',async()=>{
 const actor={id:1,source:'key'};let pos=0,closed=false,ended=false;
 const channel={stat(_p,cb){cb(null,{size:1});},open(_p,_f,cb){cb(null,Buffer.from('handle'));},read(_h,buf,_o,n,p,cb){assert.equal(p,pos);buf.fill(1);pos+=n;cb(null,n,buf,p);},close(_h,cb){closed=true;cb();},end(){assert.equal(closed,true);}};
 const handler=createSftp({DIR:'/fixture',knownHosts:'/fixture',getTarget:()=>({id:1}),exec:()=>{},sessions:new Map(),authorized:()=>true,webAuth:{stillActive:()=>true,scope:()=>true,canIdentity:()=>true},required:id=>id,safeAudit:()=>{},connect:async()=>({conn:{sftp(cb){cb(null,channel);},end(){ended=true;}},t:{host_id:1}})});
 await assert.rejects(handler('/api/sftp/download',{identity_id:1,path:'/fixture'},actor),{status:413});
 assert.equal(pos,8*1024*1024+1);assert.equal(closed,true);assert.equal(ended,true);
});
