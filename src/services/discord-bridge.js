'use strict';
const discordApproval=require('../approval/discord');
function createDiscordBridge({db,DIR,transaction,audit,one,many,webAuth,allowed,validJob,reviewOwner,err}){
 function eligibleHuman(id){
  if(!Number.isSafeInteger(id)||id<=0)return false;
  const user=webAuth.user(id);
  return !!(user&&user.kind==='human'&&user.enabled===1&&user.must_change===0&&!webAuth.mfaRequired(id));
 }
 function inspect(id,c){
  // A single shared channel cannot safely route distinct host owners.
  const audience=c?.approvers;
  if(!c?.enabled||!Array.isArray(audience)||audience.length!==1)return null;
  const owner=audience[0].user_id;
  const job=one("SELECT * FROM jobs WHERE id=? AND status='pending' AND expires>?",id,Date.now());
  if(!job?.request_binding||!eligibleHuman(owner)||!validJob(job,allowed(job.agent_id,job.identity_id),false)||!reviewOwner(job.agent_id,job.identity_id,owner,job.created))return null;
  return {id:job.id,status:job.status,expires:job.expires,binding:job.request_binding,web_only:true};
 }
 let scanKey=null,cursor=null;
 function pendingJobs(c){
  if(!c.enabled||c.approvers.length!==1){scanKey=null;cursor=null;return [];}
  const owner=c.approvers[0].user_id,key=JSON.stringify([c.revision,owner]);
  if(scanKey!==key){scanKey=key;cursor=null;}
  const now=Date.now(),selected=[];
  // Bound authorization checks per tick, but advance past rejected rows.
  // The ID tie-breaker handles requests with the same creation timestamp.
  const rows=many("SELECT j.id,j.created FROM jobs j JOIN identities i ON i.id=j.identity_id JOIN host_ownership o ON o.host_id=i.host_id WHERE o.owner_id=? AND j.status='pending' AND j.created<=? AND j.expires>? AND NOT EXISTS(SELECT 1 FROM discord_deliveries d WHERE d.job_id=j.id)"+(cursor?" AND (j.created,j.id)>(?,?)":"")+" ORDER BY j.created,j.id LIMIT 100",owner,now-3000,now,...(cursor?[cursor.created,cursor.id]:[]));
  for(let index=0;index<rows.length;index++){
   const row=rows[index];
   cursor=row;
   if(inspect(row.id,c))selected.push({id:row.id});
   if(selected.length===3){
    if(index===rows.length-1&&rows.length<100)cursor=null;
    return selected;
   }
  }
  // Revisit skipped rows after the end; authorization may have changed.
  if(rows.length<100)cursor=null;
  return selected;
 }
 const discord=discordApproval.install({db,dir:DIR,transaction,audit,ownerScoped:true,pendingJobs,
 adminId:name=>{const id=one("SELECT id FROM web_users WHERE username=?",name)?.id;return eligibleHuman(id)?id:null;},
 inspect,
 // Actionable delivery remains disabled until owner-specific audience routing
 // and dispatch-time authorization are implemented together.
 decide:()=>err('Use the host owner inbox',403)
 });
 return discord;
}
module.exports={createDiscordBridge};
