'use strict';
const {rollbackAndThrow}=require('../core/storage');

const {randomUUID}=require('node:crypto');
const {canResolveAccess,accessReviewer}=require('../approval/owner-inbox');
const ttl=15*60_000;
const purposes=['monitoring','diagnostics','maintenance','other'];
const idPattern=/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const fail=(message,status=400)=>{throw Object.assign(Error(message),{status});};
function validate(input,keys){
 if(!input||typeof input!=='object'||Array.isArray(input)||Object.keys(input).some(k=>!keys.includes(k)))
  fail('Invalid access request fields');
}
function install({db,one,webAuth,exec,audit,allowed,admit=()=>{}}){
 db.exec(`CREATE TABLE IF NOT EXISTS access_requests(
  id TEXT PRIMARY KEY,agent_id INTEGER NOT NULL,identity_id INTEGER NOT NULL,
  minutes INTEGER NOT NULL,purpose TEXT NOT NULL,created INTEGER NOT NULL,expires INTEGER NOT NULL,
  status TEXT NOT NULL CHECK(status IN ('pending','reviewed','dismissed','expired','revoked'))
 );
 CREATE INDEX IF NOT EXISTS access_requests_agent_created ON access_requests(agent_id,created);
 CREATE UNIQUE INDEX IF NOT EXISTS access_requests_pending_pair ON access_requests(agent_id,identity_id) WHERE status='pending';`);
 function transaction(fn){
  db.exec('BEGIN IMMEDIATE');
  try{const value=fn();db.exec('COMMIT');return value;}
  catch(e){rollbackAndThrow(db,e);}
 }
 function expire(now){exec("UPDATE access_requests SET status='expired' WHERE status='pending' AND expires<=?",now);}
 function view(row){return {request_id:row.id,identity_id:row.identity_id,minutes:row.minutes,purpose:row.purpose,status:row.status,created:row.created,expires:row.expires};}
 function submit(agent,input){
  validate(input,['identity_id','minutes','purpose']);
  const {identity_id:id,minutes,purpose}=input;
  if(!Number.isSafeInteger(id)||id<1||!Number.isInteger(minutes)||minutes<1||minutes>240||!purposes.includes(purpose))
   fail('Specify an identity, 1–240 minutes and a supported purpose');
  if(!allowed(agent,id))fail('SSH identity not granted',403);
  admit();return transaction(()=>{
   const now=Date.now();
   if(!accessReviewer({one,webAuth},agent,id,now))fail('No eligible host owner available to review access requests',409);
   expire(now);
   exec("DELETE FROM access_requests WHERE status<>'pending' AND created<?",now-7*86400_000);
   const current=one("SELECT * FROM access_requests WHERE agent_id=? AND identity_id=? AND status='pending'",agent,id);
   if(current){
    if(!accessReviewer({one,webAuth},agent,id,current.created))fail('Pending access request no longer has an eligible host owner',409);
    if(current.minutes===minutes&&current.purpose===purpose)return view(current);
    fail('An access request is already pending for this identity',409);
   }
   if(one('SELECT COUNT(*) n FROM access_requests WHERE agent_id=? AND created>?',agent,now-3600_000).n>=10||
      one("SELECT COUNT(*) n FROM access_requests WHERE agent_id=? AND status='pending'",agent).n>=5||
      one("SELECT COUNT(*) n FROM access_requests WHERE status='pending'").n>=200||one('SELECT COUNT(*) n FROM access_requests').n>=10000)
    fail('Access request limit reached',429);
   const request={id:randomUUID(),identity_id:id,minutes,purpose,created:now,expires:now+ttl,status:'pending'};
   exec('INSERT INTO access_requests VALUES(?,?,?,?,?,?,?,?)',request.id,agent,id,minutes,purpose,now,request.expires,request.status);
   audit('agent:'+agent,'access.request',request.id);
   return view(request);
  });
 }
 function lookup(agent,input){
  validate(input,['request_id']);
  if(!idPattern.test(typeof input.request_id==='string'?input.request_id:''))fail('Invalid request identifier');
  expire(Date.now());
  const row=one('SELECT * FROM access_requests WHERE id=? AND agent_id=?',input.request_id,agent);
  if(!row||!allowed(agent,row.identity_id))fail('Access request not found',404);
  return view(row);
 }
 function resolve(actor,input){
  validate(input,['request_id','decision']);
  const {request_id:id,decision}=input;
  if(!idPattern.test(typeof id==='string'?id:'')||!['reviewed','dismissed'].includes(decision))fail('Invalid access request resolution');
  expire(Date.now());
  return transaction(()=>{
   const row=one('SELECT * FROM access_requests WHERE id=?',id);
   if(!row||!canResolveAccess({one,webAuth},actor,id)||!allowed(row.agent_id,row.identity_id))fail('Access request is no longer pending',409);
   const result=exec("UPDATE access_requests SET status=? WHERE id=? AND status='pending' AND expires>?",decision,id,Date.now());
   if(result.changes!==1)fail('Access request is no longer pending',409);
   audit('user:'+actor.id,'access.request.'+decision,id);
   return view({...row,status:decision});
  });
 }
 function revoke(agent,identity){
  if(agent!==null&&identity!==null)exec("UPDATE access_requests SET status='revoked' WHERE status='pending' AND agent_id=? AND identity_id=?",agent,identity);
  else if(agent!==null)exec("UPDATE access_requests SET status='revoked' WHERE status='pending' AND agent_id=?",agent);
  else if(identity!==null)exec("UPDATE access_requests SET status='revoked' WHERE status='pending' AND identity_id=?",identity);
 }
 return {submit,lookup,resolve,revoke};
}
module.exports={install,purposes};
