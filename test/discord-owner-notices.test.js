'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const {createDiscordBridge}=require('../src/services/discord-bridge');
const discord=require('../src/approval/discord');
test('shared channel receives only generic notices for a single independent owner',()=>{
 const install=discord.install;let options;
 discord.install=value=>{options=value;return {};};
 try{
  const job={id:'11111111-2222-4333-8444-555555555555',status:'pending',expires:Date.now()+60000,created:Date.now()-5000,agent_id:7,identity_id:8,request_binding:'fixture-binding',command:'systemctl restart example.service'};
  let permitted=true,owner=2,live=true;
  createDiscordBridge({one:()=>job,many:()=>[{id:job.id}],humanAdmin:()=>live,allowed:()=>({mode:'temporary'}),validJob:()=>permitted,reviewOwner:(_a,_i,id)=>id===owner,err:(message,status)=>{throw Object.assign(Error(message),{status});}});
  const config={enabled:true,approvers:[{user_id:2}],disclose:[job.command],disclose_destination:true,web_url:'https://example.com'};
  const notice=options.inspect(job.id,config);
  assert.ok(notice);
  assert.deepEqual(options.pendingJobs(config),[{id:job.id}]);
  const n=discord.notification(notice,config);
  assert.equal(n.exact,false);assert.equal(n.payload.components[0].components[0].style,5);
  assert.ok(!JSON.stringify(n).includes(job.command));assert.ok(!JSON.stringify(n).includes(job.id));
  assert.equal(options.inspect(job.id,{...config,approvers:[{user_id:2},{user_id:3}]}),null);
  assert.deepEqual(options.pendingJobs({...config,approvers:[{user_id:2},{user_id:3}]}),[]);
  owner=3;assert.equal(options.inspect(job.id,config),null);
  owner=2;permitted=false;assert.equal(options.inspect(job.id,config),null);
  permitted=true;live=false;assert.equal(options.inspect(job.id,config),null);
  assert.throws(()=>options.decide({}),{status:403});
 }finally{discord.install=install;}
});
test('owner-notice mode disables old settings and refuses external decisions after fresh opt-in',async()=>{
 const {DatabaseSync}=require('node:sqlite'),{randomBytes}=require('node:crypto');
 const db=new DatabaseSync(':memory:'),env={AI_REVIEW_SETTINGS_KEY:randomBytes(32).toString('base64')};
 const guild='100000000000000001',channel='100000000000000002',person='100000000000000003';
 const base={db,env,adminId:()=>2,inspect:()=>null,decide:()=>assert.fail('external decision'),autoStart:false};
 let service;
 try{
  service=discord.install(base);
  const config={enabled:true,revision:0,guild_id:guild,channel_id:channel,approvers:[{discord_id:person,username:'fixture-admin'}],disclose:['uptime'],disclose_destination:true,token:['synthetic','discord','fixture','token','only'].join('.')};
  service.save(config);await service.shutdown();
  service=discord.install({...base,ownerScoped:true});
  assert.equal(service.summary().enabled,false);assert.equal(service.summary().revision,2);
  const {token,...fresh}=config;
  assert.equal(typeof token,'string');
  assert.equal(service.save({...fresh,revision:2}).enabled,true);
  assert.equal(service.authorizedDecision({revision:3,channel_id:channel,user_id:2,discord_id:person}),false);
 }finally{if(service)await service.shutdown();db.close();}
});
