'use strict';
const discordApproval=require('../approval/discord');
function createDiscordBridge({db,DIR,transaction,audit,one,many,exec,webAuth,allowed,validJob,reviewOwner,hardDenied,execute,err}){
 function eligibleHuman(id){
  if(!Number.isSafeInteger(id)||id<=0)return false;
  const user=webAuth.user(id);
  return !!(user&&user.kind==='human'&&user.enabled===1&&user.must_change===0&&!webAuth.mfaRequired(id));
 }
 function adminId(name){
  const id=one("SELECT id FROM web_users WHERE username=?",name)?.id;
  return eligibleHuman(id)?id:null;
 }
 function inspect(id,c){
  const audience=c?.approvers,dm=c?.dm_approvals===true;
  if(!c?.enabled||!Array.isArray(audience)||!audience.length||(!dm&&audience.length!==1))return null;
  const job=one("SELECT * FROM jobs WHERE id=? AND status='pending' AND expires>?",id,Date.now());
  const target=job?.request_binding&&allowed(job.agent_id,job.identity_id);
  if(!target||!validJob(job,target,false))return null;
  const owner=audience.find(a=>eligibleHuman(a.user_id)&&reviewOwner(job.agent_id,job.identity_id,a.user_id,job.created));
  if(!owner)return null;
  const notice={id:job.id,status:job.status,expires:job.expires,binding:job.request_binding,web_only:true};
  // Never expose a truncated/redacted destination as if it were exact. Leave
  // root and standing jobs in the WebUI and keep the opt-in command allowlist.
  const destination=target.username+'@'+target.address+':'+target.port;
  if(dm&&adminId(owner.username)===owner.user_id&&discord.isLinked(owner.user_id,owner.discord_id)&&target.mode==='temporary'&&target.username!=='root'&&
     c.disclose_destination===true&&c.disclose.includes(job.command)&&discordApproval.allowedCommand(job.command)&&
     /^[A-Za-z0-9_.@:/-]{1,100}$/.test(destination)&&!hardDenied(job.agent_id,job.identity_id,job.command)){
   return {...notice,web_only:false,command:job.command,target:destination,dm_recipient:owner.discord_id,approver_id:owner.user_id};
  }
  return audience.length===1?notice:null;
 }
 let scanKey=null,cursor=null;
 function pendingJobs(c){
  if(!c.enabled||!c.approvers.length||(!c.dm_approvals&&c.approvers.length!==1)){scanKey=null;cursor=null;return [];}
  const owners=JSON.stringify(c.approvers.map(a=>a.user_id)),key=JSON.stringify([c.revision,owners]);
  if(scanKey!==key){scanKey=key;cursor=null;}
  const now=Date.now(),selected=[];
  // Bound authorization checks per tick, but advance past rejected rows.
  const rows=many("SELECT j.id,j.created FROM jobs j JOIN identities i ON i.id=j.identity_id JOIN host_ownership o ON o.host_id=i.host_id WHERE o.owner_id IN (SELECT value FROM json_each(?)) AND j.status='pending' AND j.created<=? AND j.expires>? AND NOT EXISTS(SELECT 1 FROM discord_deliveries d WHERE d.job_id=j.id)"+(cursor?" AND (j.created,j.id)>(?,?)":"")+" ORDER BY j.created,j.id LIMIT 100",owners,now-3000,now,...(cursor?[cursor.created,cursor.id]:[]));
  for(let index=0;index<rows.length;index++){
   const row=rows[index];
   cursor=row;
   if(inspect(row.id,c))selected.push({id:row.id});
   if(selected.length===3){
    if(index===rows.length-1&&rows.length<100)cursor=null;
    return selected;
   }
  }
  if(rows.length<100)cursor=null;
  return selected;
 }
 function decide(record){
  if(typeof record?.approve!=='boolean'||!discord.authorizedDecision?.(record))err('Use the host owner inbox',403);
  const status=record.approve?'queued':'denied';
  transaction(()=>{
   const c=discord.decisionSettings(),job=inspect(record.job_id,c);
   if(!job||job.web_only||job.binding!==record.binding||job.approver_id!==record.user_id||
      job.dm_recipient!==record.discord_id||!discord.authorizedDecision(record))err('Use the host owner inbox',403);
   const changed=exec("UPDATE jobs SET status=?,approval_user=?,approval_source='human_discord' WHERE id=? AND status='pending' AND expires>? AND request_binding=?",status,record.user_id,record.job_id,Date.now(),record.binding);
   if(changed.changes!==1)err('Pending request not found or expired',409);
   if(record.approve)exec('INSERT INTO discord_decisions(job_id,revision,user_id,discord_id,channel_id,binding) VALUES(?,?,?,?,?,?)',record.job_id,record.revision,record.user_id,record.discord_id,record.channel_id,record.binding);
   audit('user:'+record.user_id,'approval.discord.'+status,record.job_id);
  });
  if(record.approve)void execute(record.job_id);
  return {status};
 }
 const discord=discordApproval.install({db,dir:DIR,audit,ownerScoped:true,pendingJobs,adminId,linkedActor:id=>webAuth.user(id)?.mfa_enabled===true,inspect,decide});
 return discord;
}
module.exports={createDiscordBridge};
