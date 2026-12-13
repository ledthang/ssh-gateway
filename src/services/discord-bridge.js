'use strict';
const discordApproval=require('../approval/discord');
function createDiscordBridge({db,DIR,transaction,audit,one,many,humanAdmin,allowed,validJob,reviewOwner,err}){
 function inspect(id,c){
  // A single shared channel cannot safely route distinct host owners.
  const audience=c?.approvers;
  if(!c?.enabled||!Array.isArray(audience)||audience.length!==1)return null;
  const owner=audience[0].user_id;
  const job=one("SELECT * FROM jobs WHERE id=? AND status='pending' AND expires>?",id,Date.now());
  if(!job?.request_binding||!humanAdmin('user:'+owner)||!validJob(job,allowed(job.agent_id,job.identity_id),false)||!reviewOwner(job.agent_id,job.identity_id,owner,job.created))return null;
  return {id:job.id,status:job.status,expires:job.expires,binding:job.request_binding,web_only:true};
 }
 function pendingJobs(c){
  if(c.approvers.length!==1)return [];
  return many("SELECT j.id FROM jobs j JOIN identities i ON i.id=j.identity_id JOIN host_ownership o ON o.host_id=i.host_id WHERE o.owner_id=? AND j.status='pending' AND j.created<=? AND j.expires>? AND NOT EXISTS(SELECT 1 FROM discord_deliveries d WHERE d.job_id=j.id) ORDER BY j.created LIMIT 100",c.approvers[0].user_id,Date.now()-3000,Date.now()).filter(({id})=>inspect(id,c)).slice(0,3);
 }
 const discord=discordApproval.install({db,dir:DIR,transaction,audit,ownerScoped:true,pendingJobs,
 adminId:name=>{const id=one("SELECT id FROM web_users WHERE username=? AND kind='human' AND role='admin' AND enabled=1 AND must_change=0",name)?.id;return id&&humanAdmin('user:'+id)?id:null;},
 inspect,
 // Actionable delivery remains disabled until owner-specific audience routing
 // and dispatch-time authorization are implemented together.
 decide:()=>err('Use the host owner inbox',403)
 });
 return discord;
}
module.exports={createDiscordBridge};
