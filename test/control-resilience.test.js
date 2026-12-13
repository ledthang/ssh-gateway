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
