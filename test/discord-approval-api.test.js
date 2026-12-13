'use strict';
const assert=require('node:assert/strict'),test=require('node:test'),fs=require('node:fs'),os=require('node:os'),path=require('node:path');
const dir=fs.mkdtempSync(path.join(os.tmpdir(),'discord-api-test-'));
process.env.DATA_DIR=dir;
const guild='100000000000000001',channel='100000000000000002',bot='100000000000000003',person='100000000000000004';
const secret=['synthetic','discord','integration','fixture','token'].join('.');
let discordService;const retired=[];
let bridge;
const integration=require('../src/approval/discord'),install=integration.install;
integration.install=options=>{bridge=options;discordService=install({...options,autoStart:false,transport:async(_token,method,route)=>{
 if(method==='PATCH'){retired.push(route);return {};}
 assert.equal(method,'GET');
 if(route==='/users/@me')return {id:bot,bot:true};
 if(route==='/channels/'+channel)return {id:channel,guild_id:guild,type:0,permission_overwrites:[{id:guild,type:0,deny:'1024',allow:'0'}]};
 throw Error('Unexpected Discord route');
}});return discordService;};
const log=console.log;let bootstrap;
console.log=(...args)=>{const line=args.join(' ');if(line.startsWith('Password: '))bootstrap=line.slice(10);};
const {server,db,adminAPI,request}=require('../server');console.log=log;integration.install=install;
test('Discord settings cannot disclose or decide commands and legacy deliveries retire',async()=>{
 await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
 const base='http://127.0.0.1:'+server.address().port,route='/api/settings/discord';
 const get=(path,headers)=>fetch(base+path,{headers});
 const post=(path,data,headers)=>fetch(base+path,{method:'POST',headers:{'content-type':'application/json',...headers},body:JSON.stringify(data)});
 try{
  assert.equal((await get(route)).status,401);
  const login=await post('/api/auth/login',{username:'admin',password:bootstrap});
  const cookie=login.headers.get('set-cookie').split(';')[0],{csrf}=await login.json(),headers={cookie,'x-csrf-token':csrf};
  assert.equal((await get(route,{cookie})).status,403);
  assert.equal((await post('/api/auth/password',{current_password:bootstrap,new_password:'Synthetic-Discord-Password-3'},headers)).status,200);
  const {token}=await (await post('/api/keys/create',{name:'fixture-admin',scopes:['agents:manage']},headers)).json();
  assert.equal((await get(route,{Authorization:'Bearer '+token})).status,403);
  assert.equal((await post(route,{enabled:false,revision:0},{cookie})).status,403);
  const command='systemctl restart example.service';
  const save=await post(route,{enabled:true,revision:0,guild_id:guild,channel_id:channel,approvers:[{discord_id:person,username:'admin'}],disclose:[command],disclose_destination:true,token:secret},headers);
  assert.equal(save.status,200);const state=await save.json();assert.equal(state.has_token,true);assert.equal(Object.hasOwn(state,'token'),false);
  assert.ok(!(await (await get(route,headers)).text()).includes(secret));
  assert.equal((await post(route,{enabled:false,revision:0},headers)).status,409);
  assert.deepEqual(await (await post(route+'/test',{revision:1},headers)).json(),{ok:true});
  const admin={id:1,role:'admin',kind:'human',enabled:1,must_change:0,source:'session'};
  const user=server.auth.api(admin,'/api/users',{username:'discord-fixture-service',kind:'service',role:'operator'}).user;
  const agent=server.auth.api(admin,'/api/keys/create',{user_id:user.id,name:'fixture-mcp',scopes:['mcp:call']});
  const host=adminAPI('POST','/api/hosts',{name:'discord-fixture-host',address:'192.0.2.10'}).id;
  const identity=adminAPI('POST','/api/identities',{host_id:host,username:'operator',key_path:'/nonexistent/fixture-key'}).id;
  adminAPI('POST','/api/toggle',{type:'host',id:host,enabled:true});
  adminAPI('POST','/api/toggle',{type:'identity',id:identity,enabled:true});
  server.auth.api(admin,'/api/users/grant',{subject_type:'user',subject_id:user.id,identity_id:identity,enabled:true});
  adminAPI('POST','/api/leases',{agent_id:agent.agent_id,identity_id:identity,minutes:5});
  const job=request(agent.agent_id,identity,command).job_id;
  const decision={job_id:job,binding:'fixture-binding',user_id:1,approve:true,discord_id:person,channel_id:channel,revision:1};
  assert.equal(bridge.inspect(job),null);
  assert.throws(()=>bridge.decide(decision),/host owner inbox/);
  assert.throws(()=>adminAPI('POST','/api/approvals',decision,'user:1',decision),/Owner decision required/);
  assert.equal(db.prepare('SELECT status FROM jobs WHERE id=?').get(job).status,'pending');
  assert.equal(db.prepare("SELECT COUNT(*) n FROM audit WHERE action='approval.discord'").get().n,0);
  db.prepare("UPDATE jobs SET status='denied' WHERE id=?").run(job);
  assert.equal(db.prepare('SELECT count(*) n FROM command_grants').get().n,0,'no reusable approvals');
  const pending=request(agent.agent_id,identity,command).job_id;
  const binding=decision.binding;
  assert.equal((await post(route,{enabled:false,revision:1},headers)).status,200);
  assert.throws(()=>bridge.decide({...decision,job_id:pending,binding}),/host owner inbox/);
  // Simulate an already queued approval awaiting an execution slot when settings changed.
  db.prepare('INSERT INTO discord_decisions VALUES(?,?,?,?,?,?)').run(pending,1,1,person,channel,binding);
  db.prepare("UPDATE jobs SET status='queued' WHERE id=?").run(pending);
  const deadline=Date.now()+2500;
  while(Date.now()<deadline&&db.prepare('SELECT status FROM jobs WHERE id=?').get(pending).status!=='pending')await new Promise(resolve=>setTimeout(resolve,50));
  assert.equal(db.prepare('SELECT status FROM jobs WHERE id=?').get(pending).status,'pending');
  assert.equal(db.prepare('SELECT count(*) n FROM discord_decisions WHERE job_id=?').get(pending).n,0);
  assert.equal((await post('/api/approvals',{job_id:pending,approve:false},headers)).status,403,'No administrator fallback on an unowned host');
  assert.equal(db.prepare('SELECT status FROM jobs WHERE id=?').get(pending).status,'pending');
  const {createRetention,LIMITS}=require('../src/core/retention'),{err}=require('../src/core/validation');
  const one=(sql,...v)=>db.prepare(sql).get(...v),many=(sql,...v)=>db.prepare(sql).all(...v),exec=(sql,...v)=>db.prepare(sql).run(...v);
  const auditWrite=(actor,action,target)=>exec('INSERT INTO audit(ts,actor,action,target) VALUES(?,?,?,?)',Date.now(),actor,action,target);
  const transaction=fn=>{db.exec('BEGIN IMMEDIATE');try{const x=fn();db.exec('COMMIT');return x;}catch(e){db.exec('ROLLBACK');throw e;}};
  exec('UPDATE jobs SET created=? WHERE id=?',Date.now()-8*86400000,job);
  exec('INSERT INTO discord_deliveries(job_id,revision,binding,exact,channel_id,message_id) VALUES(?,?,?,?,?,?)',job,1,decision.binding,1,channel,'100000000000000005');
  // Historical standing jobs must retire through the same path as temporary jobs.
  const standing='22222222-3333-4444-8555-666666666666';
  exec("INSERT INTO jobs(id,agent_id,identity_id,command,status,created,access_mode) VALUES(?,?,?,?,?,?,?)",standing,agent.agent_id,identity,command,'completed',Date.now()-8*86400000,'standing');
  exec('INSERT INTO discord_deliveries(job_id,revision,binding,exact,channel_id,message_id) VALUES(?,?,?,?,?,?)',standing,1,'fixture-standing-binding',1,channel,'100000000000000006');
  const ret=createRetention({DIR:dir,one,many,exec,transaction,audit:auditWrite,err,space:()=>LIMITS.reserveBytes+1024});ret.sweep();
  for(const id of [job,standing]){
   const history=one('SELECT command,result_revoked FROM jobs WHERE id=?',id);
   assert.equal(history.command,null);assert.equal(history.result_revoked,1);assert.equal(bridge.inspect(id),null);
   assert.throws(()=>bridge.decide({...decision,job_id:id}),/host owner inbox/);
  }
  assert.equal((await (await get(route,headers)).json()).cleanup_pending,2);
  await discordService.tick();
  assert.deepEqual(new Set(retired),new Set(['/channels/'+channel+'/messages/100000000000000005','/channels/'+channel+'/messages/100000000000000006']));
  assert.equal((await (await get(route,headers)).json()).cleanup_pending,0);
 }finally{await server.shutdown();if(server.listening)await new Promise(resolve=>server.close(resolve));db.close();fs.rmSync(dir,{recursive:true,force:true});}
});
