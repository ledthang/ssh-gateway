'use strict';
const discordApproval=require('../approval/discord');
function createDiscordBridge({db,DIR,transaction,audit,one,humanAdmin,err}){
const discord=discordApproval.install({db,dir:DIR,transaction,audit,
 adminId:name=>{const id=one("SELECT id FROM web_users WHERE username=? AND kind='human' AND role='admin' AND enabled=1 AND must_change=0",name)?.id;return id&&humanAdmin('user:'+id)?id:null;},
 // Never send command details or accept remote decisions until delivery is owner-scoped.
 inspect:()=>null,
 decide:()=>err('Use the host owner inbox',403)
 });
 return discord;
}
module.exports={createDiscordBridge};
