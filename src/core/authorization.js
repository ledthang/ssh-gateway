'use strict';
function createAuthorization({one,webAuth,num}){
function target(agent,identity){
 return one('SELECT i.id,i.username,i.key_path,i.enabled ie,h.address,h.port,h.enabled he,COALESCE(g.enabled,1) ge,COALESCE(g.mode,\'temporary\') mode FROM identities i JOIN hosts h ON h.id=i.host_id LEFT JOIN grants g ON g.identity_id=i.id AND g.agent_id=? WHERE i.id=?',agent,identity);
}
// Use the same live credential check for request admission and the job lifecycle.
function activeAgent(by,value){
 const column=by==='hash'?'k.hash':'a.id';
 const principal=one(`SELECT a.id,a.name,k.user_id FROM agents a
  JOIN web_keys k ON k.agent_id=a.id
  JOIN web_users u ON u.id=k.user_id
  WHERE ${column}=? AND a.enabled=1 AND
   (k.revoked=0 AND k.expires>? AND u.enabled=1 AND u.must_change=0
    AND u.role IN ('admin','operator')
    AND EXISTS (SELECT 1 FROM json_each(CASE WHEN json_valid(k.scopes) THEN k.scopes ELSE '[]' END)
     WHERE key IS NOT NULL AND typeof(key)='integer' AND value='mcp:call'))`,value,Date.now());
 return principal&&!webAuth.mfaRequired(principal.user_id)?principal:null;
}
function allowed(a,i){
 const principal=activeAgent('id',a);
 const t=principal&&webAuth.hasIdentityPermission(principal.user_id,i,'mcp:call')&&target(a,i);
 // Legacy executors see standing as disabled (enabled=0), including after rollback.
 return t&&t.ie===1&&t.he===1&&((t.mode==='temporary'&&t.ge===1)||(t.mode==='standing'&&t.ge===0&&t.username!=='root'))?t:null;
}
function humanAdmin(actor){
 const match=typeof actor==='string'&&/^user:([1-9][0-9]*)$/.exec(actor);
 return match&&!webAuth.mfaRequired(Number(match[1]))&&one("SELECT id FROM web_users WHERE id=? AND kind='human' AND role='admin' AND enabled=1 AND must_change=0",num(Number(match[1])))?.id;
}
function standingReviewer(a,id){
 // A human cannot approve a request issued by their own linked key.
 return id&&humanAdmin('user:'+id)&&!one('SELECT id FROM web_keys WHERE agent_id=? AND user_id=?',a,id);
}
function validJob(j,t,requireApproval=true){
 if(!t||t.mode!==j.access_mode||j.result_revoked)return false;
 if(requireApproval&&j.approval_user!=null&&!standingReviewer(j.agent_id,j.approval_user))return false;
 if(requireApproval&&j.approval_until!=null&&j.approval_until<=Date.now())return false;
 if(t.mode==='temporary')return leaseValid(j.lease_id,j.agent_id,j.identity_id);
 return t.mode==='standing'&&j.lease_id===null&&(!requireApproval||standingReviewer(j.agent_id,j.standing_approver));
}
function activeLease(a,i){return one('SELECT id,expires FROM leases WHERE agent_id=? AND identity_id=? AND revoked=0 AND expires>? ORDER BY expires DESC LIMIT 1',a,i,Date.now());}
function leased(a,i){return !!activeLease(a,i);}
function leaseValid(id,a,i){return !!one('SELECT id FROM leases WHERE id=? AND agent_id=? AND identity_id=? AND revoked=0 AND expires>?',id,a,i,Date.now());}

 return {target,activeAgent,allowed,humanAdmin,standingReviewer,validJob,activeLease,leased,leaseValid};
}
module.exports={createAuthorization};
