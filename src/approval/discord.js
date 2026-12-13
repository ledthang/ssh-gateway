'use strict';
const crypto=require('node:crypto');
const WebSocket=require('ws');
const {storageKey}=require('./provider');
const snow=v=>typeof v==='string'&&/^[0-9]{17,20}$/.test(v);
const tokenOk=v=>typeof v==='string'&&/^[A-Za-z0-9_.-]{30,200}$/.test(v);
const interactionTokenOk=v=>typeof v==='string'&&/^[A-Za-z0-9_.-]{20,512}$/.test(v);
const bad=(message,status=400)=>{throw Object.assign(Error(message),{status});};
const fixed=new Set(['uptime','free -h','df -h','hostname','id','date']);
const allowedCommand=cmd=>typeof cmd==='string'&&!/[\r\n]/.test(cmd)&&(fixed.has(cmd)||/^systemctl (?:is-active|is-enabled|restart|start|stop) [A-Za-z0-9][A-Za-z0-9_.@-]{0,63}$/.test(cmd)||/^systemctl show [A-Za-z0-9][A-Za-z0-9_.@-]{0,63} --property=ActiveState,SubState --no-pager$/.test(cmd));
const linkOf=value=>{
 if(!value)return '';
 try{const u=new URL(value);return u.protocol==='https:'&&!u.username&&!u.password&&!u.search&&!u.hash&&u.pathname==='/'?u.origin:null;}catch{return null;}
};
const safeLabel=v=>String(v??'').replace(/[^A-Za-z0-9_.@:/ -]/g,'?').slice(0,100);
function seal(token,key){
 const iv=crypto.randomBytes(12),cipher=crypto.createCipheriv('aes-256-gcm',key,iv);
 cipher.setAAD(Buffer.from('ssh-gateway/discord/v1'));
 return Buffer.concat([iv,cipher.update(token,'utf8'),cipher.final(),cipher.getAuthTag()]).toString('base64');
}
function unseal(box,key){
 if(!box||!key)return null;
 try{const b=Buffer.from(box,'base64');if(b.length<58||b.length>228)return null;
  const cipher=crypto.createDecipheriv('aes-256-gcm',key,b.subarray(0,12));cipher.setAAD(Buffer.from('ssh-gateway/discord/v1'));cipher.setAuthTag(b.subarray(-16));
  const token=Buffer.concat([cipher.update(b.subarray(12,-16)),cipher.final()]).toString('utf8');return tokenOk(token)?token:null;
 }catch{return null;}
}
async function rest(token,method,route,body){
 // All paths are constructed exclusively from validated snowflakes and fixed API routes.
 const response=await fetch('https://discord.com/api/v10'+route,{method,redirect:'error',signal:AbortSignal.timeout(2500),
  headers:{...(token?{Authorization:'Bot '+token}:{}),'Content-Type':'application/json'},...(body?{body:JSON.stringify(body)}:{})});
 if(!response.ok){await response.body?.cancel().catch(()=>{});throw Error('Discord request failed ('+response.status+')');}
 if(response.status===204||!response.body)return null;
 const reader=response.body.getReader();let bytes=0;const chunks=[];
 try{while(true){const {done,value}=await reader.read();if(done)break;bytes+=value.length;if(bytes>65536)throw Error('Discord response too large');chunks.push(Buffer.from(value));}
  return JSON.parse(Buffer.concat(chunks).toString('utf8'));
 }finally{await reader.cancel().catch(()=>{});reader.releaseLock();}
}
function privateChannel(channel,c){
 return channel?.id===c.channel_id&&channel.guild_id===c.guild_id&&channel.type===0&&
  Array.isArray(channel.permission_overwrites)&&channel.permission_overwrites.some(o=>{
   try{return o.id===c.guild_id&&o.type===0&&(BigInt(o.deny)&1024n)!==0n&&(BigInt(o.allow)&1024n)===0n;}catch{return false;}
  });
}
function notification(job,c){
 if(job.web_only){
  const buttons=c.web_url?[{type:1,components:[{type:2,style:5,label:'Open owner inbox',url:c.web_url+'/'}]}]:[];
  return {exact:false,payload:{content:'An SSH approval is pending. Review it in the authenticated WebUI owner inbox.',allowed_mentions:{parse:[]},components:buttons}};
 }
 const commandVisible=c.disclose.includes(job.command)&&allowedCommand(job.command),destinationVisible=c.disclose_destination===true;
 const exact=commandVisible&&destinationVisible;
 const content=['SSH approval requested','Request: '+job.id,'Expires: <t:'+Math.floor(job.expires/1000)+':R>',...(commandVisible?['Command: `'+job.command+'`']:[]),...(destinationVisible&&commandVisible?['Target: '+safeLabel(job.target)]:[]),...(!exact?['Review in WebUI.']:[])].join('\n');
 const buttons=[];
 if(exact)buttons.push({type:2,style:3,label:'Approve once',custom_id:'sg:a:'+job.id},{type:2,style:4,label:'Deny',custom_id:'sg:d:'+job.id});
 if(c.web_url)buttons.push({type:2,style:5,label:'Open WebUI',url:c.web_url+'/admin#jobs'});
 return {exact,payload:{content,allowed_mentions:{parse:[]},components:buttons.length?[{type:1,components:buttons}]:[]}};
}
function install({db,dir,env=process.env,adminId,inspect,decide,ownerScoped=false,pendingJobs,transport=rest,connect=url=>new WebSocket(url,{maxPayload:1024*1024,followRedirects:false,handshakeTimeout:5000}),autoStart=true}){
 db.exec("CREATE TABLE IF NOT EXISTS discord_settings(id INTEGER PRIMARY KEY CHECK(id=1),revision INTEGER NOT NULL,enabled INTEGER NOT NULL,config TEXT NOT NULL,secret_box TEXT); CREATE TABLE IF NOT EXISTS discord_deliveries(job_id TEXT PRIMARY KEY,revision INTEGER NOT NULL,binding TEXT NOT NULL,exact INTEGER NOT NULL,channel_id TEXT NOT NULL,message_id TEXT,finished INTEGER NOT NULL DEFAULT 0)");
 const get=db.prepare('SELECT * FROM discord_settings WHERE id=1');
 const empty={guild_id:'',channel_id:'',web_url:'',approvers:[],disclose:[],disclose_destination:false};
 // Old actionable messages must not survive the new disclosure policy.
 const prior=get.get();if(prior&&!Object.hasOwn(JSON.parse(prior.config),'disclose_destination')){
  const config={...JSON.parse(prior.config),disclose:[],disclose_destination:false};
  db.prepare('UPDATE discord_settings SET revision=revision+1,config=? WHERE id=1').run(JSON.stringify(config));
 }
 if(ownerScoped&&prior&&!JSON.parse(prior.config).owner_scoped_notices){
  const current=get.get(),config={...JSON.parse(current.config),owner_scoped_notices:true};
  db.prepare('UPDATE discord_settings SET enabled=0,revision=revision+1,config=? WHERE id=1').run(JSON.stringify(config));
 }
 const key=()=>storageKey(env,dir);
 let socket=null,heartbeat=null,handshake=null,reconnectAt=0,ready=false,botId=null,busy=false,closed=false,generation=0,connectRevision=null,seq=null,ack=true,status='Disabled';
 const interactions=new Set();
 let cleanupOffset=0;
 function cleanupBatch(c){const rows=db.prepare('SELECT * FROM discord_deliveries WHERE message_id IS NOT NULL AND finished=0 ORDER BY revision,job_id').all().filter(row=>retirementNeeded(c,row));if(!rows.length)return [];const start=cleanupOffset%rows.length;cleanupOffset=(start+3)%rows.length;return rows.slice(start).concat(rows.slice(0,start)).slice(0,3);}
 const tickTimer=autoStart?setInterval(()=>void tick(),3000):null;tickTimer?.unref();
 function settings(){
  const row=get.get(),cfg=row?JSON.parse(row.config):empty;
  const token=unseal(row?.secret_box,key());
  return {...cfg,revision:row?.revision??0,enabled:!!row?.enabled&&!!token,configured:!!row?.enabled,has_token:!!row?.secret_box,token};
 }
 function retirementNeeded(c,row){
  if(!c.enabled||row.revision!==c.revision)return true;
  try{const j=inspect(row.job_id,c);return (ownerScoped&&row.exact===1)||j?.status!=='pending'||j.expires<=Date.now()||j.binding!==row.binding||!c.approvers.every(a=>adminId(a.username)===a.user_id);}catch{return true;}
 }
 function summary(){
  const {token,...cfg}=settings();
  const known=db.prepare('SELECT * FROM discord_deliveries WHERE finished=0 AND message_id IS NOT NULL').all();
  return {...cfg,connected:ready&&connectRevision===cfg.revision,status:cfg.enabled?status:'Disabled',can_store_secret:!!key(),cleanup_pending:known.filter(row=>retirementNeeded(cfg,row)).length,delivery_uncertain:db.prepare('SELECT COUNT(*) n FROM discord_deliveries WHERE message_id IS NULL AND finished=0').get().n};
 }
 function authorizedDecision(record){if(closed||ownerScoped)return false;const c=settings();return c.enabled&&c.disclose_destination===true&&record.revision===c.revision&&record.channel_id===c.channel_id&&c.approvers.some(a=>a.discord_id===record.discord_id&&a.user_id===record.user_id&&adminId(a.username)===a.user_id);}
 function save(data){
  const old=settings();
  if(!Number.isInteger(data.revision)||data.revision!==old.revision)bad('Discord settings changed. Refresh before saving.',409);
  if(typeof data.enabled!=='boolean')bad('Invalid Discord mode');
  let config={guild_id:old.guild_id,channel_id:old.channel_id,web_url:old.web_url,approvers:old.approvers,disclose:old.disclose,disclose_destination:old.disclose_destination===true};
  let box=get.get()?.secret_box??null;
  if(data.enabled){
   if(!snow(data.guild_id)||!snow(data.channel_id))bad('Enter valid server and channel IDs');
   const web_url=linkOf(data.web_url);if(web_url===null)bad('WebUI URL must be an HTTPS origin');
   if(!Array.isArray(data.approvers)||!data.approvers.length||data.approvers.length>20)bad('Map 1–20 Discord approvers');
   const approvers=data.approvers.map(x=>{
    if(!snow(x?.discord_id)||typeof x.username!=='string')bad('Invalid approver mapping');
    const id=adminId(x.username);if(!id)bad(ownerScoped?'Approver must be an active human gateway account with completed setup':'Approver must be an active human gateway administrator');
    return {discord_id:x.discord_id,username:x.username,user_id:id};
   });
   if(new Set(approvers.map(x=>x.discord_id)).size!==approvers.length||new Set(approvers.map(x=>x.user_id)).size!==approvers.length)bad('Duplicate approver mapping');
   if(!Array.isArray(data.disclose)||data.disclose.length>50||data.disclose.some(cmd=>!allowedCommand(cmd)))bad('Disclosure entries must be exact supported command forms (maximum 50)');
   if(data.disclose_destination!==undefined&&typeof data.disclose_destination!=='boolean')bad('Invalid destination disclosure');
   config={guild_id:data.guild_id,channel_id:data.channel_id,web_url,approvers,disclose:[...new Set(data.disclose)],disclose_destination:data.disclose_destination===true};
  }
  if(ownerScoped)config.owner_scoped_notices=true;
  if(Object.hasOwn(data,'token')){
   if(data.token===null){if(data.enabled)bad('Disable Discord before removing its token');box=null;}
   else{if(!data.enabled||!tokenOk(data.token))bad('Invalid bot token');const root=key();if(!root)bad('Settings encryption key unavailable');box=seal(data.token,root);}
  }
  if(data.enabled&&!unseal(box,key()))bad('A valid saved bot token is required');
  db.prepare("INSERT INTO discord_settings VALUES(1,1,?,?,?) ON CONFLICT(id) DO UPDATE SET revision=revision+1,enabled=excluded.enabled,config=excluded.config,secret_box=excluded.secret_box").run(data.enabled?1:0,JSON.stringify(config),box);
  return summary();
 }
 function disconnect(delay=10000){
  generation++;ready=false;botId=null;connectRevision=null;seq=null;ack=true;
  if(heartbeat)clearInterval(heartbeat);heartbeat=null;if(handshake)clearTimeout(handshake);handshake=null;
  if(socket){const old=socket;socket=null;try{old.terminate();}catch{}}
  reconnectAt=Date.now()+delay;status='Disconnected';
 }
 function changed(){disconnect(0);}
 function current(c){if(closed)return false;const live=settings();return live.enabled&&live.revision===c.revision&&live.token===c.token;}
 async function check(c){
  if(!c.enabled)throw Error('Discord is disabled or token unavailable');
  const me=await transport(c.token,'GET','/users/@me');
  if(!me?.bot||!snow(me.id))throw Error('Discord bot identity unavailable');
  const channel=await transport(c.token,'GET','/channels/'+c.channel_id);
  if(!privateChannel(channel,c))throw Error('Use a private guild text channel with @everyone View Channel denied');
  return me.id;
 }
 async function test(){const c=settings();try{await check(c);return current(c)?{ok:true}:{ok:false,error:'Discord settings changed'};}catch{return {ok:false,error:'Discord bot/channel validation failed. Check token, channel permissions and IDs.'};}}
 const rowFor=id=>db.prepare('SELECT * FROM discord_deliveries WHERE job_id=?').get(id);
 async function interact(c,interaction){
  // Only the authenticated outbound Gateway dispatch calls this function.
  if(ownerScoped||!c.disclose_destination||!current(c)||!ready||interaction?.type!==3||!snow(interaction.id)||!interactionTokenOk(interaction.token)||interaction.application_id!==botId)return;
  const match=/^sg:([ad]):([a-f0-9-]{36})$/.exec(interaction.data?.custom_id||'');
  if(!match)return;
  const id=match[2],uid=interaction.member?.user?.id;
  const mapped=c.approvers.find(x=>x.discord_id===uid),eventGeneration=generation;
  const authorized=()=>{
   if(eventGeneration!==generation||!current(c)||!ready||interaction.guild_id!==c.guild_id||interaction.channel_id!==c.channel_id||interaction.message?.author?.id!==botId||!mapped||interaction.member?.user?.bot||adminId(mapped.username)!==mapped.user_id)return false;
   const delivery=rowFor(id),job=inspect(id,c);
   return !!(delivery?.message_id&&interaction.message.id===delivery.message_id&&delivery.channel_id===c.channel_id&&delivery.revision===c.revision&&delivery.exact===1&&!delivery.finished&&job&&job.owner_id!==mapped.user_id&&job.binding===delivery.binding&&job.status==='pending'&&job.expires>Date.now());
  };
  const callback='/interactions/'+interaction.id+'/'+interaction.token+'/callback';
  if(!authorized()){try{await transport(null,'POST',callback,{type:4,data:{content:'Request unavailable or not authorized. Use WebUI.',flags:64,allowed_mentions:{parse:[]}}});}catch{}return;}
  // Acknowledge within Discord's deadline before attempting a decision.
  try{await transport(null,'POST',callback,{type:6});}catch{return;}
  if(!authorized())return;
  try{
   const channel=await transport(c.token,'GET','/channels/'+c.channel_id);
   if(!privateChannel(channel,c)||!authorized())return;
   // Revalidate the live immutable request and principal again in the server.
   decide({job_id:id,binding:rowFor(id).binding,user_id:mapped.user_id,approve:match[1]==='a',discord_id:uid,channel_id:c.channel_id,revision:c.revision});
  }catch{/* A concurrent WebUI decision or revocation wins. */}
 }
 function open(c,expectedBot){
  const gen=++generation;connectRevision=c.revision;status='Connecting';let ws;
  try{ws=connect('wss://gateway.discord.gg/?v=10&encoding=json');socket=ws;}catch{disconnect();return;}
  const live=()=>!closed&&generation===gen&&socket===ws&&current(c);
  handshake=setTimeout(()=>{if(live()&&!ready)disconnect(15000);},15000);handshake.unref();
  const send=data=>{if(live()&&ws.readyState===1)ws.send(JSON.stringify(data));};
  const pulse=()=>{if(!live())return;if(!ack){disconnect();return;}ack=false;send({op:1,d:seq});};
  ws.on('message',raw=>{
   if(!live())return;let event;try{event=JSON.parse(raw.toString());}catch{disconnect();return;}
   if(Number.isInteger(event.s))seq=event.s;
   if(event.op===10){
    const interval=event.d?.heartbeat_interval;if(!Number.isFinite(interval)||interval<1000||interval>120000||heartbeat){disconnect();return;}
    heartbeat=setInterval(pulse,interval);heartbeat.unref();pulse();
    send({op:2,d:{token:c.token,intents:0,properties:{os:process.platform,browser:'ssh-gateway',device:'ssh-gateway'}}});
   }else if(event.op===11)ack=true;
   else if(event.op===1){send({op:1,d:seq});}
   else if(event.op===7||event.op===9)disconnect(15000);
   else if(event.op===0&&event.t==='READY'){if(event.d?.user?.id!==expectedBot||!event.d.user.bot){disconnect();return;}botId=expectedBot;ready=true;status='Connected';clearTimeout(handshake);handshake=null;}
   else if(event.op===0&&event.t==='INTERACTION_CREATE'&&ready&&interactions.size<8){const pending=interact(c,event.d).catch(()=>{});interactions.add(pending);void pending.finally(()=>interactions.delete(pending));}
  });
  ws.on('error',()=>{if(live())disconnect();});
  ws.on('close',()=>{if(live())disconnect(15000);});
 }
 async function tick(){
  if(busy||closed)return;busy=true;
  try{
   const c=settings();
   // Retire stale messages even if delivery is disabled or the channel changed.
   // A removed/replaced token may no longer own them; retain the warning rather than pretending deletion succeeded.
   if(c.token)for(const row of cleanupBatch(c)){
    try{await transport(c.token,'PATCH','/channels/'+row.channel_id+'/messages/'+row.message_id,{content:'SSH request closed. Review history in WebUI.',components:[],allowed_mentions:{parse:[]}});db.prepare('UPDATE discord_deliveries SET finished=1 WHERE job_id=?').run(row.job_id);}catch{/* Keep outstanding for retry and operator visibility. */}
    if(settings().revision!==c.revision)return;
   }
   if(!c.enabled){if(socket)disconnect(0);return;}
   if(socket&&connectRevision!==c.revision)disconnect(0);
   if(!socket&&Date.now()>=reconnectAt){try{const expectedBot=await check(c);if(current(c))open(c,expectedBot);}catch{status='Bot/channel unavailable';reconnectAt=Date.now()+30000;}}
   if(!ready||!current(c))return;
   // Check channel privacy before disclosure; a channel can be made public after setup.
   const channel=await transport(c.token,'GET','/channels/'+c.channel_id);
   if(!current(c)||!privateChannel(channel,c)||!c.approvers.every(a=>adminId(a.username)===a.user_id)){
    // Privacy or audience changed: invalidate all outstanding buttons before cleanup.
    if(current(c))db.prepare('UPDATE discord_settings SET enabled=0,revision=revision+1 WHERE id=1').run();
    disconnect(30000);return;
   }
   if(db.prepare('SELECT COUNT(*) n FROM discord_deliveries WHERE finished=0').get().n>=500){status='Notification backlog full; review cleanup in WebUI';return;}
   const pending=pendingJobs?pendingJobs(c):db.prepare("SELECT id FROM jobs WHERE status='pending' AND created<=? AND expires>? AND NOT EXISTS(SELECT 1 FROM discord_deliveries d WHERE d.job_id=jobs.id) ORDER BY created LIMIT 3").all(Date.now()-3000,Date.now());
   for(const {id} of pending){
    if(!current(c))return;const j=inspect(id,c);if(!j||j.status!=='pending'||!j.binding||j.expires<=Date.now())continue;
    const n=notification(j,c);
    // Reserve before sending. Uncertain delivery is not retried (no duplicate actionable messages).
    const reserve=db.prepare('INSERT OR IGNORE INTO discord_deliveries(job_id,revision,binding,exact,channel_id) VALUES(?,?,?,?,?)').run(id,c.revision,j.binding,n.exact?1:0,c.channel_id);
    if(!reserve.changes)continue;
    try{const m=await transport(c.token,'POST','/channels/'+c.channel_id+'/messages',n.payload);
     if(snow(m?.id)&&m.channel_id===c.channel_id)db.prepare('UPDATE discord_deliveries SET message_id=? WHERE job_id=?').run(m.id,id);
    }catch{/* Remains available through WebUI. */}
   }
  }catch{status='Discord unavailable';disconnect(30000);}finally{busy=false;}
 }
 async function shutdown(){closed=true;if(tickTimer)clearInterval(tickTimer);disconnect();while(busy)await new Promise(resolve=>setTimeout(resolve,25));await Promise.allSettled([...interactions]);}
 return {summary,save,changed,test,tick,shutdown,authorizedDecision};
}
module.exports={install,notification,allowedCommand,privateChannel};
