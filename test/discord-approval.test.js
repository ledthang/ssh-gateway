'use strict';
const {DatabaseSync}=require('node:sqlite'),{EventEmitter}=require('node:events');
const test=require('node:test'),assert=require('node:assert/strict'),fs=require('node:fs'),os=require('node:os'),path=require('node:path');
const {install,notification,allowedCommand,privateChannel}=require('../src/approval/discord');
const guild='100000000000000001',channel='100000000000000002',bot='100000000000000003',person='100000000000000004',message='100000000000000005',interactionId='100000000000000006';
const jobId='11111111-2222-4333-8444-555555555555';
const credential=['synthetic','discord','fixture','only','token'].join('.');
const channelInfo={id:channel,guild_id:guild,type:0,permission_overwrites:[{id:guild,type:0,deny:'1024',allow:'0'}]};
class FakeSocket extends EventEmitter{
 constructor(){super();this.readyState=1;this.sent=[];}
 send(data){this.sent.push(JSON.parse(data));}
 terminate(){this.readyState=3;this.emit('close');}
 event(t,d){this.emit('message',JSON.stringify({op:0,t,d,s:1}));}
}
function fixture(t){
 const db=new DatabaseSync(':memory:'),dir=fs.mkdtempSync(path.join(os.tmpdir(),'discord-approval-test-'));
 db.exec('CREATE TABLE jobs(id TEXT PRIMARY KEY,status TEXT,created INTEGER,expires INTEGER)');
 const job={id:jobId,status:'pending',binding:'immutable-request',owner_id:2,command:'systemctl restart example.service',target:'operator@example',requester:'fixture-key',expires:Date.now()+60000,reason:'human review'};
 db.prepare('INSERT INTO jobs VALUES(?,?,?,?)').run(job.id,job.status,Date.now()-5000,job.expires);
 let socket,active=true,privacy=true,callbacksFail=false,decisions=0;const failedPatches=new Set();const calls=[];
 const cfg={revision:0,enabled:true,guild_id:guild,channel_id:channel,web_url:'https://gateway.example.com',approvers:[{discord_id:person,username:'admin'}],disclose:[job.command],disclose_destination:true,token:credential};
 const transport=async(token,method,route,body)=>{
  calls.push({method,route,body});
  if(route==='/users/@me')return {id:bot,bot:true};
  if(route==='/channels/'+channel)return privacy?channelInfo:{...channelInfo,permission_overwrites:[]};
  if(route.endsWith('/callback')){if(callbacksFail)throw Error('callback failed');return null;}
  if(method==='POST'&&route.endsWith('/messages'))return {id:message,channel_id:channel};
  if(method==='PATCH'){if(failedPatches.has(route))throw Error('fixture retirement failure');return {};}
  throw Error('Unexpected route');
 };
 const service=install({db,dir,env:{},autoStart:false,adminId:name=>active&&name==='admin'?1:null,inspect:id=>id===job.id?{...job}:null,
  decide:data=>{if(job.status!=='pending')throw Error('already resolved');decisions++;job.status=data.approve?'queued':'denied';db.prepare('UPDATE jobs SET status=? WHERE id=?').run(job.status,job.id);},
  transport,connect:url=>{assert.equal(url,'wss://gateway.discord.gg/?v=10&encoding=json');socket=new FakeSocket();return socket;}});
 t.after(async()=>{await service.shutdown();db.close();fs.rmSync(dir,{recursive:true,force:true});});
 const start=async()=>{service.save(cfg);await service.tick();socket.emit('message',JSON.stringify({op:10,d:{heartbeat_interval:40000}}));socket.emit('message','{"op":11}');socket.event('READY',{user:{id:bot,bot:true}});await service.tick();};
 const click=(overrides={})=>socket.event('INTERACTION_CREATE',{id:interactionId,token:'synthetic.interaction.fixture.token',application_id:bot,type:3,guild_id:guild,channel_id:channel,member:{user:{id:person}},message:{id:message,author:{id:bot}},data:{custom_id:'sg:a:'+jobId},...overrides});
 return {db,service,cfg,job,calls,start,click,decisions:()=>decisions,socket:()=>socket,active:v=>active=v,privacy:v=>privacy=v,failCallback:v=>callbacksFail=v,failedPatches};
}
const settle=()=>new Promise(resolve=>setImmediate(resolve));
test('explicit disclosure only; arbitrary and compound commands are never sent or actionable',()=>{
 const config={disclose:['systemctl restart example.service'],disclose_destination:true,web_url:'https://gateway.example.com'};
 const base={id:jobId,expires:Date.now()+60000,target:'secret-target',requester:'secret-requester'};
 for(const command of ['cat /etc/shadow','echo token=secret','systemctl restart example.service; id','systemctl restart other.service']){
  const n=notification({...base,command},config);assert.equal(n.exact,false);assert.ok(!n.payload.content.includes(command));assert.ok(!n.payload.content.includes(base.target));assert.ok(!JSON.stringify(n.payload.components).includes('Approve once'));
 }
 assert.equal(allowedCommand('systemctl restart example.service\n'),false);
 const n=notification({...base,command:config.disclose[0]},config);assert.equal(n.exact,true);assert.ok(n.payload.content.includes(config.disclose[0]));assert.deepEqual(n.payload.allowed_mentions,{parse:[]});
 const opaque=notification({...base,command:config.disclose[0]},{...config,disclose_destination:false});assert.equal(opaque.exact,false);assert.ok(!opaque.payload.content.includes(base.target));assert.ok(!n.payload.content.includes(base.requester));
 assert.equal(privateChannel(channelInfo,{channel_id:channel,guild_id:guild}),true);
 assert.equal(privateChannel({...channelInfo,permission_overwrites:[]},{channel_id:channel,guild_id:guild}),false);
});
test('settings encrypt token, reject stale revisions and revoke old buttons on disable',async t=>{
 const f=fixture(t);await f.start();
 assert.equal(f.service.summary().connected,true);assert.equal(Object.hasOwn(f.service.summary(),'token'),false);
 const decision={revision:1,channel_id:channel,discord_id:person,user_id:1};assert.equal(f.service.authorizedDecision(decision),true);f.active(false);assert.equal(f.service.authorizedDecision(decision),false);f.active(true);
 assert.ok(!JSON.stringify(f.db.prepare('SELECT * FROM discord_settings').get()).includes(credential));
 assert.throws(()=>f.service.save(f.cfg),/changed/);
 f.service.save({revision:1,enabled:false});f.service.changed();
 assert.equal(f.service.summary().cleanup_pending,1);await f.service.tick();assert.equal(f.service.summary().cleanup_pending,0);
 assert.equal(f.service.summary().enabled,false);assert.equal(f.service.summary().has_token,true);assert.equal(f.service.authorizedDecision(decision),false);
 f.service.save({revision:2,enabled:false,token:null});assert.equal(f.service.summary().has_token,false);
});
test('authenticated Gateway click is message-bound and consumed once, with resolved message update',async t=>{
 const f=fixture(t);await f.start();assert.equal(f.socket().sent.find(x=>x.op===2).d.intents,0);
 f.click({channel_id:guild});f.click({member:{user:{id:bot}}});f.click({message:{id:guild,author:{id:bot}}});await settle();assert.equal(f.decisions(),0);
 f.click();f.click();await settle();assert.equal(f.decisions(),1);await f.service.tick();
 assert.ok(f.calls.some(x=>x.method==='PATCH'&&x.body.components.length===0));
});
test('live revocation, self approval, expiration, binding change, private channel change and callback failure fail closed',async t=>{
 const f=fixture(t);await f.start();
 f.active(false);f.click();await settle();f.active(true);
 f.job.owner_id=1;f.click();await settle();f.job.owner_id=2;
 const expires=f.job.expires;f.job.expires=Date.now()-1;f.click();await settle();f.job.expires=expires;
 f.job.binding='changed';f.click();await settle();f.job.binding='immutable-request';
 f.privacy(false);f.click();await settle();f.privacy(true);
 f.failCallback(true);f.click();await settle();f.failCallback(false);
 assert.equal(f.decisions(),0);
 f.click();await settle();assert.equal(f.decisions(),1);
});
test('disconnect leaves requests pending and old socket events cannot approve',async t=>{
 const f=fixture(t);await f.start();const old=f.socket();old.emit('message','{"op":7}');
 assert.equal(f.service.summary().connected,false);f.click();await settle();assert.equal(f.decisions(),0);assert.equal(f.job.status,'pending');
});

test('channel audience policy change invalidates buttons and retires prior message',async t=>{
 const f=fixture(t);await f.start();f.privacy(false);await f.service.tick();
 assert.equal(f.service.summary().enabled,false);assert.equal(f.service.summary().cleanup_pending,1);
 await f.service.tick();assert.equal(f.service.summary().cleanup_pending,0);
 assert.equal(f.service.authorizedDecision({revision:1,channel_id:channel,discord_id:person,user_id:1}),false);
 assert.ok(f.calls.some(x=>x.method==='PATCH'&&x.body.components.length===0&&!x.body.content.includes(f.job.command)));
});
test('expired notification is retired even when configuration stays unchanged',async t=>{
 const f=fixture(t);await f.start();f.job.expires=Date.now()-1;
 assert.equal(f.service.summary().cleanup_pending,1);await f.service.tick();assert.equal(f.service.summary().cleanup_pending,0);
});

test('retirement does not need retained command payload',async t=>{
 const f=fixture(t);await f.start();f.job.status='completed';f.job.command=null;f.job.binding=null;
 assert.equal(f.service.summary().cleanup_pending,1);await f.service.tick();assert.equal(f.service.summary().cleanup_pending,0);
});

test('missing history can retire; a failed message cleanup does not starve other rows',async t=>{
 const f=fixture(t);await f.start();
 const absent='22222222-3333-4444-8555-666666666666',otherMessage='100000000000000007';
 f.db.prepare('INSERT INTO discord_deliveries(job_id,revision,binding,exact,channel_id,message_id) VALUES(?,?,?,?,?,?)').run(absent,1,'fixture-absent',1,channel,otherMessage);
 f.job.status='completed';f.job.command=null;
 const failedRoute='/channels/'+channel+'/messages/'+message;
 f.failedPatches.add(failedRoute);
 assert.equal(f.service.summary().cleanup_pending,2);
 await f.service.tick();
 assert.equal(f.service.summary().cleanup_pending,1);
 assert.equal(f.db.prepare('SELECT finished FROM discord_deliveries WHERE job_id=?').get(absent).finished,1);
 f.failedPatches.delete(failedRoute);await f.service.tick();
 assert.equal(f.service.summary().cleanup_pending,0);
});
