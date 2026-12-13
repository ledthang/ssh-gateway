'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const {reservedControl,isGrowth}=require('../src/http/control');
test('reserved capacity requires authenticated scoped administrator and CSRF',()=>{
 let actor=null,scope=true,csrf=true;
 const auth={authenticate:(_req,touch)=>{assert.equal(touch,false);return actor;},stillActive:()=>true,scope:()=>scope,csrf:()=>csrf};
 const req={method:'POST'};
 assert.equal(reservedControl('/api/auth/login',req,auth),false);
 assert.equal(reservedControl('/api/toggle',req,auth),false);
 actor={role:'operator'};assert.equal(reservedControl('/api/toggle',req,auth),false);
 actor={role:'admin'};assert.equal(reservedControl('/api/toggle',req,auth),true);
 scope=false;assert.equal(reservedControl('/api/toggle',req,auth),false);scope=true;csrf=false;assert.equal(reservedControl('/api/toggle',req,auth),false);
 assert.equal(isGrowth('/api/toggle',{enabled:false}),false);assert.equal(isGrowth('/api/toggle',{enabled:true}),true);
 assert.equal(isGrowth('/api/sftp/upload',{}),true);assert.equal(isGrowth('/api/keys/revoke',{}),false);
});

test('audited host mutation rolls back on a synthetic audit write failure',async()=>{
 const fs=require('node:fs'),os=require('node:os'),path=require('node:path');
 const {createApplication}=require('../src/application'),{loadConfig}=require('../src/config');
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'control-audit-fixture-'));let app;
 try{
  app=createApplication(loadConfig({DATA_DIR:dir}));
  app.db.exec("CREATE TEMP TRIGGER fail_fixture_audit BEFORE INSERT ON audit WHEN NEW.action='host.create' BEGIN SELECT RAISE(ABORT,'fixture audit failure'); END");
  assert.throws(()=>app.adminAPI('POST','/api/hosts',{name:'example-host',address:'example.com'},'user:1'),/fixture audit failure/);
  assert.equal(app.db.prepare('SELECT COUNT(*) n FROM hosts').get().n,0);
 }finally{if(app)await app.close();fs.rmSync(dir,{recursive:true,force:true});}
});

test('login audit failure rolls back new session and never issues a session cookie',async()=>{
 const fs=require('node:fs'),os=require('node:os'),path=require('node:path');const {createApplication}=require('../src/application'),{loadConfig}=require('../src/config'),{hashPassword}=require('../src/auth/identity');
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'login-audit-fixture-'));let app;
 try{
  app=createApplication(loadConfig({DATA_DIR:dir}));const password='Synthetic_fixture_password_1234';app.db.prepare('UPDATE web_users SET password=?,must_change=0 WHERE id=1').run(hashPassword(password));
  app.db.exec("CREATE TEMP TRIGGER fail_login_audit BEFORE INSERT ON audit WHEN NEW.action='web.login' BEGIN SELECT RAISE(ABORT,'fixture audit failure'); END");
  await new Promise(r=>app.server.listen(0,'127.0.0.1',r));const url='http://127.0.0.1:'+app.server.address().port+'/api/auth/login';
  const login=()=>fetch(url,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({username:'admin',password})});
  const failed=await login();assert.equal(failed.status,500);assert.equal(failed.headers.get('set-cookie'),null);assert.equal(app.db.prepare('SELECT COUNT(*) n FROM web_sessions').get().n,0);
  app.db.exec('DROP TRIGGER fail_login_audit');const ok=await login();assert.equal(ok.status,200);assert.ok(ok.headers.get('set-cookie'));assert.equal(app.db.prepare('SELECT COUNT(*) n FROM web_sessions').get().n,1);
 }finally{if(app)await app.close();fs.rmSync(dir,{recursive:true,force:true});}
});

test('online login rejects excess work, preserves control access and rechecks password after derivation',async()=>{
 const fs=require('node:fs'),os=require('node:os'),path=require('node:path');
 const {createApplication}=require('../src/application'),{loadConfig}=require('../src/config'),{hashPassword}=require('../src/auth/identity');
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'auth-budget-fixture-'));let app;
 try{
  app=createApplication(loadConfig({DATA_DIR:dir}));const {db,server}=app,auth=server.auth;
  const password='Synthetic_fixture_password_1234',replacement=hashPassword('Synthetic_replacement_1234');
  db.prepare('UPDATE web_users SET password=?,must_change=0 WHERE id=1').run(hashPassword(password));
  let cookie;await auth.login({headers:{}},{setHeader(_k,v){cookie=v.split(';')[0];}},{username:'admin',password});
  await new Promise(r=>server.listen(0,'127.0.0.1',r));
  const res={setHeader(){assert.fail('Stale password must not issue a cookie');}};
  const login=()=>auth.login({headers:{}},res,{username:'admin',password});
  const first=assert.rejects(login(),{status:401}),second=assert.rejects(login(),{status:401});
  await assert.rejects(login(),{status:429});
  db.prepare('UPDATE web_users SET password=? WHERE id=1').run(replacement);
  const control=await fetch('http://127.0.0.1:'+server.address().port+'/api/auth/me',{headers:{cookie}});
  assert.equal(control.status,200);
  await Promise.all([first,second]);
  await assert.rejects(login(),{status:401});
 }finally{if(app)await app.close();fs.rmSync(dir,{recursive:true,force:true});}
});

test('human host enrollment records the creator atomically and refuses API-key enrollment',async()=>{
 const fs=require('node:fs'),os=require('node:os'),path=require('node:path');
 const {createApplication}=require('../src/application'),{loadConfig}=require('../src/config'),{hashPassword}=require('../src/auth/identity');
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'ownership-fixture-'));let app;
 try{
  app=createApplication(loadConfig({DATA_DIR:dir}));const {db,server}=app,auth=server.auth;
  const password='Synthetic_fixture_password_1234';
  db.prepare('UPDATE web_users SET password=?,must_change=0 WHERE id=1').run(hashPassword(password));
  let cookie;const login=await auth.login({headers:{}},{setHeader(_k,v){cookie=v.split(';')[0];}},{username:'admin',password});
  const actor=auth.authenticate({headers:{cookie}});
  const key=auth.api(actor,'/api/keys/create',{name:'fixture-host-management',scopes:['hosts:manage']});
  const service=auth.api(actor,'/api/users',{username:'fixture-service',kind:'service'}).user;
  await new Promise(r=>server.listen(0,'127.0.0.1',r));
  const endpoint='http://127.0.0.1:'+server.address().port+'/api/hosts';
  const post=(headers,name)=>fetch(endpoint,{method:'POST',headers:{...headers,'content-type':'application/json'},body:JSON.stringify({name,address:'example.com',owner_id:service.id})});
  const denied=await post({authorization:'Bearer '+key.token},'key-fixture');
  assert.equal(denied.status,403);assert.equal(db.prepare('SELECT COUNT(*) n FROM hosts').get().n,0);
  const created=await post({cookie,'x-csrf-token':login.csrf},'human-fixture');assert.equal(created.status,200);
  const {id}=await created.json();
  assert.equal(db.prepare('SELECT owner_id FROM host_ownership WHERE host_id=?').get(id).owner_id,actor.id);
  assert.throws(()=>db.prepare('UPDATE host_ownership SET owner_id=? WHERE host_id=?').run(service.id,id),/Invalid host ownership change/);
  db.exec("CREATE TEMP TRIGGER fail_owner_audit BEFORE INSERT ON audit WHEN NEW.action='host.owner.assign' BEGIN SELECT RAISE(ABORT,'fixture ownership audit failure'); END");
  const failed=await post({cookie,'x-csrf-token':login.csrf},'rollback-fixture');
  assert.equal(failed.status,500);
  assert.equal(db.prepare('SELECT COUNT(*) n FROM hosts').get().n,1);
  assert.equal(db.prepare('SELECT COUNT(*) n FROM host_ownership').get().n,1);
 }finally{if(app)await app.close();fs.rmSync(dir,{recursive:true,force:true});}
});
