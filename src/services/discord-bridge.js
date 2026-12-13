'use strict';
const discordApproval=require('../approval/discord');
function createDiscordBridge({db,DIR,transaction,audit,one,allowed,activeAgent,validJob,hardDenied,reviewBinding,standingReviewer,humanAdmin,err,adminAPI}){
const discord=discordApproval.install({db,dir:DIR,transaction,audit,
 adminId:name=>{const id=one("SELECT id FROM web_users WHERE username=? AND kind='human' AND role='admin' AND enabled=1 AND must_change=0",name)?.id;return id&&humanAdmin('user:'+id)?id:null;},
 inspect:id=>{const j=one('SELECT * FROM jobs WHERE id=?',id);if(!j)return null;if(j.status!=='pending'||typeof j.command!=='string')return {...j,binding:null};const t=allowed(j.agent_id,j.identity_id),principal=activeAgent('id',j.agent_id);return {...j,binding:validJob(j,t,false)&&!hardDenied(j.agent_id,j.identity_id,j.command)?reviewBinding(j,t):null,owner_id:principal?.user_id,target:t?t.username+'@'+t.address+':'+t.port:'Unavailable',requester:principal?.name,reason:one('SELECT reason FROM command_reviews WHERE job_id=?',id)?.reason};},
 decide:({job_id,binding,user_id,approve,discord_id,channel_id,revision})=>{
  const j=one("SELECT * FROM jobs WHERE id=? AND status='pending'",job_id),t=j&&allowed(j.agent_id,j.identity_id);
  if(!j||j.expires<=Date.now()||!standingReviewer(j.agent_id,user_id)||!validJob(j,t,false)||hardDenied(j.agent_id,j.identity_id,j.command)||reviewBinding(j,t)!==binding)err('Request unavailable',403);
  const source={discord_id,channel_id,revision,user_id,binding};
  if(!discord.authorizedDecision(source))err('Discord authorization changed',403);
  return adminAPI('POST','/api/approvals',{job_id,approve},'user:'+user_id,source);
 }});

 return discord;
}
module.exports={createDiscordBridge};
