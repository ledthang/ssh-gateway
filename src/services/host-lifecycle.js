'use strict';
const path=require('node:path');
function createHostLifecycle({one,many,exec,audit,transaction,str,num,err,managed,clearStanding,revoke,revokeConsole,getWebFeatures}){
 const host=id=>{const h=one('SELECT * FROM hosts WHERE id=? AND archived=0',num(id));if(!h)err('Host not found',404);return h;};
 const identity=id=>{const i=one('SELECT * FROM identities WHERE id=? AND archived=0',num(id));if(!i)err('SSH account not found',404);return i;};
 const folder=value=>{if(typeof value!=='string'||value.length>80||/[\0\r\n]/.test(value))err('Invalid group name');return value.trim();};
 function invalidate(id){
  clearStanding(null,id);revoke(null,id);revokeConsole(id);getWebFeatures().revokeSessions(id);
  exec('UPDATE jobs SET result_revoked=1 WHERE identity_id=?',id);
  exec('DELETE FROM web_permissions WHERE identity_id=?',id);
 }
 function assertArchivable(i){
  if(i.enabled)err('Disable the SSH account before archiving',409);
  const m=one('SELECT status FROM managed_ssh WHERE identity_id=?',i.id);
  if(m&&m.status!=='revoked')err('Revoke the managed key before archiving; remove its remote authorization',409);
 }
 return function lifecycle(route,d,actor){
  if(route==='/api/hosts/update'){
   const h=host(d.id),name=str(d.name,64),address=str(d.address,253),port=num(d.port,1,65535);
   if(!/^[A-Za-z0-9][A-Za-z0-9.-]*$/.test(address))err('Invalid host address');
   if((address!==h.address||port!==h.port)&&(h.enabled||one('SELECT id FROM identities WHERE host_id=? LIMIT 1',h.id)))err('Destination is immutable once accounts exist; enroll a new host',409);
   if(one('SELECT id FROM hosts WHERE name=? AND id<>?',name,h.id))err('Host name already exists',409);
   transaction(()=>{exec('UPDATE hosts SET name=?,address=?,port=?,folder=? WHERE id=?',name,address,port,folder(d.folder),h.id);audit(actor,'host.update',h.id);});
   return {ok:true};
  }
  if(route==='/api/hosts/group-rename'){
   const from=folder(d.from),to=folder(d.to);if(!from||from===to)err('Choose a different group name');
   const changed=transaction(()=>{const result=exec('UPDATE hosts SET folder=? WHERE folder=? AND archived=0',to,from);audit(actor,'host.group.rename',result.changes);return result.changes;});
   return {ok:true,changed};
  }
  if(route==='/api/identities/update'){
   const i=identity(d.id);if(i.enabled)err('Disable the SSH account first',409);
   if(one('SELECT identity_id FROM managed_ssh WHERE identity_id=?',i.id))err('Use managed key rotation or replacement',409);
   const key=str(d.key_path,2048);if(!path.isAbsolute(key))err('Use an absolute mounted private key path');
   managed.ensureLegacyPath(key);
   transaction(()=>{invalidate(i.id);exec('UPDATE identities SET key_path=? WHERE id=?',key,i.id);audit(actor,'identity.credential.replace',i.id);});
   return {ok:true};
  }
  if(route==='/api/identities/archive'||route==='/api/hosts/archive'){
   if(d.confirm!==true)err('Explicit archive confirmation required');
   const h=route==='/api/hosts/archive'?host(d.id):null;
   if(h?.enabled)err('Disable the host before archiving',409);
   const accounts=h?many('SELECT * FROM identities WHERE host_id=? AND archived=0',h.id):[identity(d.id)];
   for(const i of accounts)assertArchivable(i);
   transaction(()=>{
    for(const i of accounts){invalidate(i.id);exec('UPDATE identities SET enabled=0,archived=1 WHERE id=?',i.id);audit(actor,'identity.archive',i.id);}
    if(h){exec('UPDATE hosts SET enabled=0,archived=1 WHERE id=?',h.id);audit(actor,'host.archive',h.id);}
   });
   return {ok:true};
  }
  return null;
 };
}
module.exports={createHostLifecycle};
