'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),crypto=require('node:crypto');
const fs=require('node:fs'),os=require('node:os'),path=require('node:path');
const {createApplication}=require('../src/application'),{loadConfig}=require('../src/config'),{hashPassword}=require('../src/auth/identity');
const {hotp,match,base32}=require('../src/auth/mfa');
test('RFC 6238 vector and replay rejection',()=>{const secret=Buffer.from('12345678901234567890');assert.equal(hotp(secret,1,8),'94287082');assert.equal(base32(Buffer.from('foo')),'MZXW6');assert.equal(match(secret,hotp(secret,1),-1,59000),1);assert.equal(match(secret,hotp(secret,1),1,59000),null);});
test('administrator MFA gate, enrollment, replay and one-time recovery',async()=>{
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'gateway-mfa-'));process.env.REQUIRE_ADMIN_MFA='true';
 let app;try{
  app=createApplication(loadConfig({DATA_DIR:dir}));const auth=app.server.auth,db=app.db;
  const password='Synthetic_fixture_password_1234';db.prepare("UPDATE web_users SET must_change=0,password=? WHERE username='admin'").run(hashPassword(password));
  const login=async otp=>{let cookie;const res={setHeader(_k,v){cookie=v.split(';')[0];}};const result=await auth.login({headers:{}},res,{username:'admin',password,otp});return {result,actor:auth.authenticate({headers:{cookie}})};};
  const first=await login();assert.equal(first.result.user.mfa_required,true);assert.equal(auth.scope(first.actor,'hosts:manage'),false);
  await assert.rejects(auth.apiHTTP(first.actor,'/api/auth/mfa/start',{password:'wrong'}));
  const {secret}=await auth.apiHTTP(first.actor,'/api/auth/mfa/start',{password});
  let bits=0,value=0,bytes=[];for(const char of secret){value=(value<<5)|'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(char);bits+=5;if(bits>=8){bytes.push((value>>>(bits-8))&255);bits-=8;}}
  const key=Buffer.from(bytes),step=Math.floor(Date.now()/30000),otp=hotp(key,step);
  const confirmed=await auth.apiHTTP(first.actor,'/api/auth/mfa/confirm',{otp});assert.equal(confirmed.recovery_codes.length,8);assert.equal(auth.stillActive(first.actor),false);
  const promptLogin=(pass,otp)=>auth.login({headers:{}},{setHeader(){assert.fail('No cookie before MFA');}},{username:'admin',password:pass,prompt_mfa:true,otp},()=>assert.fail('No successful login before MFA'));
  await assert.rejects(promptLogin('wrong'),/Invalid username/);
  assert.deepEqual(await promptLogin(password),{factor_required:true});
  await assert.rejects(promptLogin('wrong',confirmed.recovery_codes[0]),/Invalid username/);
  assert.equal(db.prepare('SELECT COUNT(*) n FROM web_sessions').get().n,0);
  assert.equal(db.prepare('SELECT COUNT(*) n FROM web_mfa_recovery').get().n,8);
  await assert.rejects(login(),/Invalid username/);await assert.rejects(login(otp),/Invalid username/);
  const second=await login(confirmed.recovery_codes[0]);assert.equal(second.result.user.mfa_enabled,true);assert.equal(auth.scope(second.actor,'hosts:manage'),true);
  await assert.rejects(login(confirmed.recovery_codes[0]),/Invalid username/);
  assert.equal(db.prepare('SELECT COUNT(*) n FROM web_mfa_recovery').get().n,7);
  assert.equal(Buffer.from(db.prepare('SELECT secret FROM web_mfa').get().secret).includes(key),false);key.fill(0);
  // Trusted local recovery must preserve MFA unless explicitly requested.
  const {execFileSync}=require('node:child_process');
  const recovery=(...args)=>execFileSync(process.execPath,[path.resolve(__dirname,'../bin/reset-admin.js'),...args],{env:{...process.env,DATA_DIR:dir},stdio:'pipe'});
  recovery();assert.equal(db.prepare('SELECT COUNT(*) n FROM web_mfa').get().n,1);
  assert.equal(auth.stillActive(second.actor),false);
  recovery('--reset-mfa');assert.equal(db.prepare('SELECT COUNT(*) n FROM web_mfa').get().n,0);
  assert.equal(db.prepare('SELECT COUNT(*) n FROM web_mfa_recovery').get().n,0);
  assert.equal(auth.user(1).mfa_required,true);assert.equal(auth.user(1).must_change,1);
 }finally{delete process.env.REQUIRE_ADMIN_MFA;if(app)await app.close();fs.rmSync(dir,{recursive:true,force:true});}
});

test('exhausted enrollment requires a fresh challenge on the fifth failed verification',()=>{
 const {DatabaseSync}=require('node:sqlite');
 const db=new DatabaseSync(':memory:');
 try{
  const mfa=require('../src/auth/mfa').install(db,'');
  const actor={id:1,sessionHash:'fixture'};
  mfa.start(actor);
  for(let i=0;i<4;i++)assert.throws(()=>mfa.confirm(actor,''),{status:401});
  assert.throws(()=>mfa.confirm(actor,''),{status:409,message:/exhausted/});
  assert.throws(()=>mfa.confirm(actor,''),{status:409,message:/expired/});
  assert.equal(mfa.enabled(1),false);
 }finally{db.close();}
});
