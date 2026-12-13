'use strict';

const eligible=` JOIN identities i ON i.id=r.identity_id AND i.enabled=1 AND i.archived=0
  JOIN hosts h ON h.id=i.host_id AND h.enabled=1 AND h.archived=0 AND h.suspended=0
  JOIN host_ownership o ON o.host_id=h.id AND o.owner_id=? AND o.assigned_at<=r.created
  JOIN web_keys k ON k.agent_id=r.agent_id AND k.user_id<>o.owner_id
  JOIN review_key_issuers p ON p.key_id=k.id AND p.agent_id=k.agent_id
   AND p.recipient_id=k.user_id AND p.issuer_id<>o.owner_id
  JOIN web_users issuer ON issuer.id=p.issuer_id AND issuer.kind='human'
  JOIN web_users u ON u.id=k.user_id
  WHERE r.status='pending' AND r.expires>?
   AND NOT EXISTS(SELECT 1 FROM web_keys other WHERE other.agent_id=k.agent_id AND other.id<>k.id) `;

function canResolveAccess({one,webAuth},actor,id){
 return webAuth.liveHuman(actor)&&!!one('SELECT 1 FROM access_requests r'+eligible+' AND r.id=?',actor.id,Date.now(),id);
}

// Read-only projection. A listed request is never authority to decide or execute.
function ownerInbox({many,webAuth,allowed,validJob,describeApproval,approvalReuseOptions},actor){
 if(!webAuth.liveHuman(actor))throw Object.assign(Error('Live human session required'),{status:403});
 const now=Date.now();
 const fields='r.id,r.agent_id,r.identity_id,r.created,r.expires,h.name AS host,i.username AS account,u.username AS requester';
 const order=' ORDER BY r.created,r.id LIMIT 200';
 const jobs=many(`SELECT ${fields},r.status,r.access_mode,r.lease_id,r.result_revoked,r.command,r.request_binding,h.address,h.port,k.name AS key_name FROM jobs r`+eligible+' AND r.result_revoked=0'+order,actor.id,now);
 const requests=many(`SELECT ${fields},r.minutes,r.purpose FROM access_requests r`+eligible+order,actor.id,now);
 function summary(r){
  return {id:r.id,host:r.host,account:r.account,requester:r.requester,created:r.created,expires:r.expires};
 }
 return {
  commands:jobs.filter(r=>r.request_binding&&validJob(r,allowed(r.agent_id,r.identity_id),false))
   .map(r=>({...summary(r),command:r.command,address:r.address,port:r.port,key:r.key_name,mode:r.access_mode,approval_phase:describeApproval(r).phase,reuse_options:approvalReuseOptions(r,allowed(r.agent_id,r.identity_id),now)})),
  access_requests:requests.filter(r=>allowed(r.agent_id,r.identity_id)?.mode==='temporary')
   .map(r=>({...summary(r),minutes:r.minutes,purpose:r.purpose}))
 };
}
module.exports={ownerInbox,canResolveAccess};
